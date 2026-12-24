# Pivot chain executor 
# Routes seed indicators to the correct connectors and returns
# a normalized result across all sources. 


import ipaddress
import re
import time
import logging
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeout
 
import config
from core import hacktivist
from core.detector import detect_type
from core.risk import CDN_RANGES, is_routable_ip, last_seen_within
from connectors.virustotal import VirusTotalConnector
from connectors.shodan import ShodanConnector
from connectors.censys import CensysConnector
from connectors.rdap import RDAPConnector, WHOISConnector

# Licensed sources. Their connectors are gitignored and absent from any clone,
# so they are imported defensively — the public engine has to run without them.
try:
    from connectors.domaintools import DomainToolsConnector
except ImportError:
    DomainToolsConnector = None

try:
    from connectors.dnsdb import DNSDBConnector
except ImportError:
    DNSDBConnector = None
from connectors.dns import DNSConnector
from connectors.passivedns import PassiveDNSConnector
from connectors.onion import OnionConnector
from connectors.mitre import MITREConnector
from connectors.bazaar import MalwareBazaarConnector
from connectors.spiderfoot import SpiderFootConnector
from connectors.urlhaus import URLhausConnector
from connectors.threatfox import ThreatFoxConnector
from connectors.otx import OTXConnector, actor_key
from connectors.cve import CVEConnector, normalize as normalize_cve
 
logging.basicConfig(
    level=logging.ERROR,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger(__name__)
 
# Ceiling on one pivot's whole connector fan-out. Wired into
# _run_parallel; previously defined and never used.
REQUEST_TIMEOUT = 25
ALLOWED_TYPES = {
    "ipv4", "domain", "url", "md5", "sha1", "sha256",
    "email", "username", "threat_group", "software", "cve"
}

# A CVE pivot waits on NVD, whose response time varies widely, and on a
# ThreatFox tag query whose own timeout is 45s. Wider than the default fan-out
# for those two only.
CVE_TIMEOUT = 50

# Dual-use tooling worth chaining anyway — offensive frameworks that do
# circulate as samples. Everything else MITRE types as "tool" is a
# living-off-the-land binary and gets skipped.
CHAINABLE_TOOLS = {
    "cobalt strike", "mimikatz", "impacket", "sliver", "brute ratel c4",
    "empire", "powersploit", "koadic", "pupy", "metasploit", "winexe",
}

# Caps the MalwareBazaar lookups fired per threat group pivot.
MAX_TOOLING_LOOKUPS = 5

# Caps the other actor names reported from OTX tags on a group's reporting.
MAX_ASSOCIATED_ACTORS = 5


# Co-tenant count above which an address reads as shared hosting, where a
# neighbour is a bystander rather than a lead. Zero current neighbours is a dead
# end; a handful means the address is close to dedicated.
SCREEN_TENANT_CEILING = 8

# Independent OTX authors above which the enumeration work is already done
# elsewhere. Counted by author rather than by pulse, since a bulk feed publishes
# daily and would otherwise read as saturation coverage.
SCREEN_PULSE_CEILING = 3

# Threat group discovery gets a longer ceiling than the default fan-out.
# OTX pulse search measures 28-58s, which is slow but is the only source that
# knows about actors ATT&CK has not profiled. Group pivots make no VirusTotal
# calls and run three connectors, so the extra wait is affordable here and
# nowhere else.
#
# Sized for two OTX attempts at 65s each plus backoff, so its retry can complete.
# Nothing slows on the happy path: as_completed returns when the batch finishes
# and only reaches this ceiling if a source hangs.
GROUP_DISCOVERY_TIMEOUT = 140


def live_dns_allowed(chained: bool) -> bool:
    """Whether a pivot may resolve its indicator live, per config.LIVE_DNS."""
    return config.LIVE_DNS == "all" or (config.LIVE_DNS == "seed" and not chained)


def _live_dns_not_asked(indicator: str, chained: bool) -> dict:
    """The dns block of a pivot that did not resolve live. Unknown, never 'no records'."""
    reason = ("live DNS runs for the seed only" if chained and config.LIVE_DNS == "seed"
              else "live DNS is off")
    return {"indicator": indicator, "source": "dns", "skipped": True, "reason": reason}


def _run_parallel(tasks: dict, timeout: int = None) -> dict:
    """
    Runs a dict of {name: callable} in parallel and returns {name: result},
    keeping errors rather than dropping them.

    The whole batch is bounded by REQUEST_TIMEOUT. Without it a single
    connector that never returns blocks the entire pivot forever: measured
    stalls of 42 and 29 minutes on a pivot that normally takes 5 seconds.
    Connectors set their own per-request timeouts, but those do not cover a
    hung browser launch or a socket that never completes a handshake.

    timeout overrides that ceiling for a specific batch. Used only where a
    source is known to be slow yet worth waiting for, rather than raising the
    global bound and losing the protection everywhere else.
    """
    timeout = REQUEST_TIMEOUT if timeout is None else timeout
    results = {}
    # Deliberately not a context manager. Its __exit__ calls
    # shutdown(wait=True), which joins every thread, so a hung connector still
    # blocks the return even once the timeout has produced its result.
    pool = ThreadPoolExecutor(max_workers=len(tasks))
    try:
        futures = {pool.submit(fn): name for name, fn in tasks.items()}
        try:
            for future in as_completed(futures, timeout=timeout):
                name = futures[future]
                try:
                    results[name] = future.result(timeout=0)
                except Exception as e:
                    results[name] = {"error": str(e)[:100], "source": name}
        except FuturesTimeout:
            pass  # Whatever finished is kept; the rest are recorded below.

        # Report stragglers as timeouts rather than leaving them absent, so a
        # slow source stays distinguishable from one that returned nothing.
        for future, name in futures.items():
            if name not in results:
                results[name] = {
                    "error": f"timed out after {timeout}s",
                    "source": name,
                }
    finally:
        # Pending work is cancelled; work already running is abandoned, since
        # Python cannot interrupt a blocked call. The pivot moves on either way.
        pool.shutdown(wait=False, cancel_futures=True)
    return results
 
 
# Feed lookups the candidate check runs at once, and its ceiling. Both feeds are
# free and quick, and a few requests at a time keeps the check light on them.
LISTING_WORKERS = 4
LISTING_TIMEOUT = 40


def _threatfox_listed(answer) -> bool | None:
    """True or False from a ThreatFox lookup, or None when it did not answer."""
    if not isinstance(answer, dict) or answer.get("error") or "found" not in answer:
        return None
    return answer["found"] is True


def _urlhaus_listed(answer) -> bool | None:
    """
    True or False from a URLhaus host lookup, or None when it did not answer.
    Only no_results says URLhaus holds nothing on the host.
    """
    if not isinstance(answer, dict) or answer.get("error") or "found" not in answer:
        return None
    if answer["found"] is True:
        return True
    return False if answer.get("reason") == "no_results" else None


# Result keys holding licensed data. Their terms bar passing it to generative
# AI, training on it, and transferring it to third parties, so nothing built
# from these may reach a model or leave the machine.
LICENSED_SOURCES = frozenset({"domaintools", "dnsdb", "ssl_info"})


def certificate_source(results: dict, licensed: bool = True) -> dict:
    """
    Whichever source actually returned certificates, preferring the checkable one.

    crt.sh first, because a reader can verify it without a subscription, then
    the legacy key older saved investigations used, then the licensed fallback,
    unless licensed is False.

    The choice is made on content rather than presence. A failed crt.sh lookup
    still returns a dict, so an `or` chain selects it and then finds nothing
    underneath, which is how a fallback ends up never being read.
    """
    keys = ("crtsh", "censys", "ssl_info") if licensed else ("crtsh", "censys")
    for key in keys:
        block = results.get(key) or {}
        if block.get("certificates"):
            return block
    return {}


def _record_seed_port(results: dict, port: int) -> None:
    """
    Keeps the port from a host:port seed, which the pivot itself drops.

    ThreatFox names a C2 as host:port and the connectors are asked only about
    the host, so the port is kept here for the write-up. Context only; nothing
    scores on it.
    """
    if not port:
        return
    results["seed_port"] = {
        "source": "seed_port",
        "port": port,
        "non_standard_port": port not in (80, 443),
    }


class PivotExecutor:
    """
    Routes seed indicators to the correct connectors and
    returns a unified result across all sources.
    Connectors fire in parallel to reduce total pivot time.
    SpiderFoot only fires when deep=True is passed.
    """
 
    def __init__(self):
        self.vt = VirusTotalConnector()
        self.shodan = ShodanConnector()
        self.whois = WHOISConnector()
        self.rdap = RDAPConnector()
        self.domaintools = DomainToolsConnector() if DomainToolsConnector else None
        self.dnsdb = DNSDBConnector() if DNSDBConnector else None
        self.dns = DNSConnector()
        self.passivedns = PassiveDNSConnector()
        self.censys = CensysConnector()
        self.ahmia = OnionConnector()
        self.mitre = MITREConnector()
        self.bazaar = MalwareBazaarConnector()
        self.spiderfoot = SpiderFootConnector()
        self.urlhaus = URLhausConnector()
        self.threatfox = ThreatFoxConnector()
        self.otx = OTXConnector()
        self.cve = CVEConnector()
        logger.info("Pivot executor initialized.")
 
    def check_listings(self, hosts: list[str]) -> dict:
        """
        Whether ThreatFox and URLhaus list each host: True, False, or None when
        the feed did not answer in time. Asks the feeds only, never the host.
        """
        jobs = {}
        for host in dict.fromkeys(hosts):
            jobs[(host, "threatfox")] = lambda h=host: _threatfox_listed(self.threatfox.query_indicator(h))
            jobs[(host, "urlhaus")] = lambda h=host: _urlhaus_listed(self.urlhaus.query_host(h))
        answers = dict.fromkeys(jobs)
        if jobs:
            pool = ThreadPoolExecutor(max_workers=LISTING_WORKERS)
            try:
                futures = {pool.submit(fn): key for key, fn in jobs.items()}
                try:
                    for future in as_completed(futures, timeout=LISTING_TIMEOUT):
                        try:
                            answers[futures[future]] = future.result(timeout=0)
                        except Exception:
                            pass  # Stays None: the feed did not answer.
                except FuturesTimeout:
                    pass
            finally:
                pool.shutdown(wait=False, cancel_futures=True)
        listings = {}
        for (host, feed), listed in answers.items():
            listings.setdefault(host, {})[feed] = listed
        return listings

    def validate(self, seed: str) -> dict:
        seed = seed.strip()
        if not seed:
            return {"valid": False, "reason": "Seed indicator is empty."}
        if len(seed) > 512:
            return {"valid": False, "reason": "Seed indicator too long."}
        result = detect_type(seed)
        if not result:
            return {"valid": False, "reason": "Could not detect indicator type."}
        if result["type"] not in ALLOWED_TYPES:
            return {"valid": False, "reason": f"Unknown indicator type: {result['type']}"}
        # The detector's indicator, not the raw seed. Identical for every type
        # except a host:port C2, where it is the host and the seed is what no
        # connector can query.
        return {"valid": True, "indicator": result["indicator"],
                "type": result["type"], "port": result.get("port")}
 
    def pivot_ip(self, ip: str, deep: bool = False, port: int = None,
                 chained: bool = False) -> dict:
        """
        Queries all relevant connectors for an IP address indicator.
        Connectors run in parallel. SpiderFoot only runs when deep=True.
        chained marks an address the chain reached, which config.LIVE_DNS
        may keep from a live reverse lookup.
        """
        logger.info(f"Starting IP pivot for: {ip[:50]}")

        tasks = {
            "virustotal": lambda: self.vt.query_ip(ip),
            "shodan": lambda: self.shodan.query_ip(ip),
            "passivedns": lambda: self.passivedns.query_ip(ip),
            "censys": lambda: self.censys.query_ip(ip),
            "ahmia": lambda: self.ahmia.search(ip),
            "tor_exit": lambda: self.ahmia.tor_exit(ip),
            "urlhaus": lambda: self.urlhaus.query_host(ip),
            "threatfox": lambda: self.threatfox.query_indicator(ip, "ipv4"),
            "otx": lambda: self.otx.query_indicator(ip, "IPv4"),
        }
        # A reverse lookup asks whoever runs the address's reverse zone, which
        # can be the address's operator.
        live = live_dns_allowed(chained)
        if live:
            tasks["dns"] = lambda: self.dns.query_ip(ip)
        # Alongside the free tier, not instead of it. The reverse lookup here is
        # what decides shared hosting versus dedicated, which mnemonic cannot
        # answer, but keeping both means a licence lapse degrades rather than
        # breaks the pivot.
        if self.dnsdb:
            tasks["dnsdb"] = lambda: self.dnsdb.query_ip(ip)

        results = _run_parallel(tasks)
        if not live:
            results["dns"] = _live_dns_not_asked(ip, chained)
        _record_seed_port(results, port)
        self._expand_family(results)
        # The free passive DNS sees few of the names on an address, and its
        # co-tenants are what an address pivot chains on. Run after the batch:
        # it shares VirusTotal's rate limiter with the lookup above, and two
        # paced waits inside one batch outlast the batch ceiling.
        results["virustotal_resolutions"] = self.vt.query_resolutions(ip, "ipv4")

        return {"indicator": ip, "type": "ipv4", "results": results}
 
    def pivot_domain(self, domain: str, deep: bool = False, port: int = None,
                     chained: bool = False) -> dict:
        """
        Queries all relevant connectors for a domain indicator.
        Connectors run in parallel. SpiderFoot only runs when deep=True.
        chained marks a name the chain reached, which config.LIVE_DNS may
        keep from a live lookup.
        """
        logger.info(f"Starting domain pivot for: {domain[:50]}")

        tasks = {
            "virustotal": lambda: self.vt.query_domain(domain),
            "whois": lambda: self._registration(domain),
            "passivedns": lambda: self.passivedns.query_domain(domain),
            # Its own key. This is crt.sh, not Censys, and filing it under
            # "censys" meant every crt.sh 502 was reported as a Censys failure —
            # days spent suspecting the wrong service.
            "crtsh": lambda: self.censys.query_domain_certificates(domain),
            "ahmia": lambda: self.ahmia.search(domain),
            "urlhaus": lambda: self.urlhaus.query_host(domain),
            "threatfox": lambda: self.threatfox.query_indicator(domain, "domain"),
            "otx": lambda: self.otx.query_indicator(domain, "domain"),
        }
        # Current state, which passive DNS cannot show, asked of the name's own
        # nameservers. Their operator sees the question.
        live = live_dns_allowed(chained)
        if live:
            tasks["dns"] = lambda: self.dns.query_domain(domain)
        # Supplements rather than replaces: DomainTools adds registrar and IP
        # history to the RDAP/WHOIS answer, DNSDB adds observation timestamps to
        # passive DNS. Both are reported under their own keys so a licensed
        # result and a public one stay distinguishable.
        if self.domaintools:
            tasks["domaintools"] = lambda: self.domaintools.query_domain(domain)
        if self.dnsdb:
            tasks["dnsdb"] = lambda: self.dnsdb.query_domain(domain)

        results = _run_parallel(tasks)
        if not live:
            results["dns"] = _live_dns_not_asked(domain, chained)
        _record_seed_port(results, port)
        self._expand_family(results)
        self._certificate_fallback(results)
        self._resolution_fallback(domain, results)

        return {"indicator": domain, "type": "domain", "results": results}

    def _resolution_fallback(self, domain: str, results: dict) -> None:
        """
        VirusTotal's passive DNS for a domain the free source has no records of.

        Only then, since each call spends rate-limited quota. A domain that no
        longer resolves and has no free history is the case it exists for: its
        old addresses are the only way the chain can continue.
        """
        if (results.get("passivedns") or {}).get("records"):
            return
        results["virustotal_resolutions"] = self.vt.query_resolutions(domain, "domain")

    def _certificate_fallback(self, results: dict) -> None:
        """
        Certificate names from Iris when crt.sh did not answer.

        crt.sh fails far more often than the domains asked about deserve, and
        every failure costs the subject alternative names a pivot chains on.
        Iris already holds those names for a domain it has a record of.

        Written to its own key, and crt.sh keeps its error. Filling the crt.sh
        result instead would erase a visibility gap and tell a reader that
        certificate transparency answered when it did not. The note says the
        names cannot be reproduced without the licence, because they cannot.
        """
        crtsh = results.get("crtsh") or {}
        if crtsh.get("certificates"):
            return

        certificates = (results.get("domaintools") or {}).get("certificates") or []
        if not certificates:
            return

        # Two different failures, and the quiet one is the more common. An
        # exhausted retry at least says so. A 200 carrying an empty list looks
        # like a domain with no certificates, and is indistinguishable from one
        # until a second source is asked. Measured on a domain whose Let's
        # Encrypt certificate names it in its own SANs: crt.sh returned zero,
        # no error, no note.
        reason = ("crt.sh did not answer" if crtsh.get("error")
                  else "crt.sh returned no certificates for a domain that has them")

        results["ssl_info"] = {
            "indicator": crtsh.get("indicator", ""),
            "type": "domain",
            "source": "domaintools:ssl_info",
            "licensed": True,
            "certificate_count": len(certificates),
            # Carries `names` in crt.sh's newline-joined shape, so everything
            # downstream reads one format whichever source answered.
            "certificates": [
                {
                    "sha1": c.get("sha1", ""),
                    "subject": c.get("subject", ""),
                    "names": "\n".join(c.get("alt_names") or []),
                }
                for c in certificates
            ],
            "note": f"{reason}, so these names come from a licensed source "
                    "and a reader without it cannot check them.",
        }

    def _expand_family(self, results: dict) -> None:
        """
        Pulls the rest of a malware family's cluster when ThreatFox names one.

        A pivot answers what a host is. This answers what else belongs to the
        same set, which infrastructure relationships alone never reach: passive
        DNS walks an address to its own past tenants, not sideways to the
        operator's other addresses.

        Runs after the fan-out because the family is only known once ThreatFox
        has replied. Stored beside the pivot and deliberately not chained, since
        a family can carry hundreds of hosts and the pivot budget is per
        indicator.
        """
        threatfox = results.get("threatfox") or {}
        if not threatfox.get("found"):
            return

        families = threatfox.get("malware_families") or []
        if not families:
            return

        cluster = self.threatfox.query_malware(families[0])
        if cluster.get("found"):
            results["threatfox_cluster"] = cluster

    def _registration(self, domain: str) -> dict:
        """
        Registration data, RDAP first and port-43 WHOIS as fallback.

        ICANN has moved gTLDs onto RDAP and retired the port-43 requirement, and
        RDAP returns structured JSON instead of free text needing a regex parse.
        Many ccTLDs still publish no RDAP service though, so WHOIS stays rather
        than being replaced.

        Kept under the "whois" result key so saved investigations and the MCP
        source filter keep working. The payload's own "source" says which
        protocol actually answered.
        """
        result = self.rdap.query_domain(domain)
        if "error" not in result:
            return result

        reason = result["error"]
        logger.info(f"RDAP unavailable for {domain[:50]} ({reason[:60]}), trying WHOIS.")

        fallback = self.whois.query_domain(domain)
        if "error" in fallback:
            # Neither answered. Report both, so the gap is not mistaken for a
            # domain with no registration.
            return {
                "error": f"RDAP: {reason[:80]} | WHOIS: {str(fallback['error'])[:80]}",
                "indicator": domain,
                "source": "rdap+whois",
            }

        fallback["fallback_from_rdap"] = reason
        return fallback

    def pivot_url(self, url: str, deep: bool = False) -> dict:
        """
        Queries URLhaus for an exact URL and decomposes it for chaining.

        A URL carries more than its host — the port and path are the lure, and
        URLhaus indexes the full string. The host is chained separately so the
        domain or IP still gets its own full pivot.
        """
        logger.info(f"Starting URL pivot for: {url[:80]}")

        parsed = urlparse(url)
        host = parsed.hostname or ""

        results = _run_parallel({
            "urlhaus": lambda: self.urlhaus.query_url(url),
            "threatfox": lambda: self.threatfox.query_indicator(url, "url"),
        })

        # Recorded so the agent can reason about the shape of the lure, which is
        # often all there is when no source has seen the URL itself.
        results["url_parts"] = {
            "source": "url_parts",
            "scheme": parsed.scheme,
            "host": host,
            "port": parsed.port,
            "path": parsed.path or "/",
            "query": parsed.query,
            "non_standard_port": bool(
                parsed.port and parsed.port not in (80, 443)
            ),
        }

        return {"indicator": url, "type": "url", "results": results}

    def pivot_hash(self, hash_val: str, deep: bool = False) -> dict:
        """
        Queries VirusTotal, MalwareBazaar and URLhaus for a file hash indicator.
        Chains into related samples via malware family tag clustering.
        MITRE enrichment runs after VT returns a malware family name.
        """
        logger.info(f"Starting hash pivot for: {hash_val[:50]}")
        results = {}
 
        try:
            # VT and Bazaar in parallel
            hash_tasks = {
                "virustotal": lambda: self.vt.query_hash(hash_val),
                "malwarebazaar": lambda: self.bazaar.query_hash(hash_val),
                "urlhaus": lambda: self.urlhaus.query_payload(hash_val),
            }
            hash_results = _run_parallel(hash_tasks)
            results.update(hash_results)
 
            vt_result = results.get("virustotal", {})
            bazaar_result = results.get("malwarebazaar", {})

            # OTX enrichment — detect hash type from length
            hash_type = "FileHash-MD5" if len(hash_val) == 32 else "FileHash-SHA1" if len(hash_val) == 40 else "FileHash-SHA256"
            results["otx"] = self.otx.query_indicator(hash_val, hash_type)
 
            # Chain into related samples via malware family tag
            malware_tag = bazaar_result.get("malware_family") if isinstance(bazaar_result, dict) else None
            if malware_tag and bazaar_result.get("found"):
                logger.info(f"Querying MalwareBazaar for related samples by tag: {malware_tag}")
                results["malwarebazaar_related"] = self.bazaar.query_tag(malware_tag)

            # The family's URLs describe other files, so they stay apart from
            # "urlhaus", which means this file itself is listed.
            if malware_tag and bazaar_result.get("found"):
                logger.info(f"Querying URLhaus for the family's URLs: {malware_tag}")
                results["urlhaus_tag"] = self.urlhaus.query_malware_family(malware_tag)
 
            # MITRE enrichment using VT malware family name
            malware_name = vt_result.get("malware_family") if isinstance(vt_result, dict) else None
            if malware_name and "error" not in vt_result:
                logger.info(f"Querying MITRE ATT&CK for software: {malware_name}")
                results["mitre"] = self.mitre.query_software(malware_name)
            else:
                results["mitre"] = {
                    "source": "mitre_attack",
                    "skipped": True,
                    "reason": "No malware family name available from VirusTotal."
                }
 
        except Exception as e:
            logger.error(f"Error during hash pivot: {str(e)[:100]}")
 
        return {"indicator": hash_val, "type": "hash", "results": results}
 
    def _chainable_tooling(self, mitre_result: dict) -> list[str]:
        """
        Picks the group's software entries worth looking up in MalwareBazaar.
        Purpose-built malware always qualifies; dual-use tooling only if it is
        in CHAINABLE_TOOLS.
        """
        if not mitre_result.get("found"):
            return []

        chainable = []
        for entry in mitre_result.get("software", []):
            name = (entry.get("name") or "").strip()
            if not name:
                continue
            if entry.get("type") == "malware" or name.lower() in CHAINABLE_TOOLS:
                chainable.append(name)

        return chainable[:MAX_TOOLING_LOOKUPS]

    def _associated_groups(self, group_name: str, otx_search) -> list[dict]:
        """
        The other adversary names OTX pulses about this actor carry, most
        authors first, each with its ATT&CK group where the name exactly is one.
        """
        if not isinstance(otx_search, dict):
            return []
        own = actor_key(group_name)
        associated = []
        for tag in otx_search.get("adversary_tags") or []:
            if actor_key(tag.get("name", "")) == own:
                continue
            associated.append({**tag, **(self.mitre.group_ref(tag["name"]) or {})})
        return associated[:MAX_ASSOCIATED_ACTORS]

    def pivot_group(self, group_name: str, deep: bool = False) -> dict:
        """
        Looks up a threat group in MITRE ATT&CK, then chains its malware into
        MalwareBazaar. Sample hashes found here get queued for hash pivots.
        """
        logger.info(f"Starting threat group pivot for: {group_name[:50]}")
        results = {}

        try:
            # MITRE alone cannot answer for an emerging actor. ATT&CK only
            # profiles groups that clear its bar, months to years after the
            # fact, so hacktivist crews and freshly named groups are simply
            # absent. OTX and the dark web index are queried alongside it so
            # "not in ATT&CK" stops being indistinguishable from "unknown".
            discovery = _run_parallel({
                "mitre": lambda: self.mitre.query_group(group_name),
                "otx_search": lambda: self.otx.search_pulses(group_name),
                "ahmia": lambda: self.ahmia.search(group_name),
            }, timeout=GROUP_DISCOVERY_TIMEOUT)
            results.update(discovery)
            mitre_result = results.get("mitre", {})

            # Kept apart from "mitre", so another group's ATT&CK coverage never
            # scores or chains as this one's.
            if not mitre_result.get("found") and "error" not in mitre_result:
                results["mitre_associated"] = self._associated_groups(
                    group_name, results.get("otx_search")
                )

            chainable = self._chainable_tooling(mitre_result)

            # A group absent from ATT&CK can still have tooling named in
            # community reporting, so fold those in when MITRE gave nothing.
            otx_families = results.get("otx_search", {})
            if isinstance(otx_families, dict):
                for family in otx_families.get("malware_families", [])[:3]:
                    if family and family.lower() not in {c.lower() for c in chainable}:
                        chainable.append(family)

            # Hacktivist read, parsed off the pulse text. ATT&CK does not profile
            # these crews, they are on Telegram rather than onion sites, and they
            # rarely have malware, so this is the only thing the pivot returns for
            # them beyond a bare count.
            otx_search = results.get("otx_search", {})
            results["hacktivist"] = hacktivist.assess(
                group_name,
                otx_search.get("pulses", []) if isinstance(otx_search, dict) else [],
            )

            chainable = chainable[:MAX_TOOLING_LOOKUPS]
            # The actor's own name alongside its ATT&CK tooling. abuse.ch labels
            # samples by actor for well known groups, and those names do not
            # always match what ATT&CK calls the tooling, so querying tooling
            # alone can miss the whole attributed corpus. Kept separate from the
            # tooling results: a sample labelled with the actor is attributed to
            # them, while a sample of commodity tooling they happen to use is
            # not, and the two must not read alike.
            # ATT&CK appends "Group" or "Team" to names abuse.ch records
            # without it, so the bare form is tried alongside the full one.
            actor_names = {group_name.strip()}
            trimmed = re.sub(r"\s+(group|team)$", "", group_name.strip(),
                             flags=re.IGNORECASE)
            if trimmed and trimmed != group_name.strip():
                actor_names.add(trimmed)
            results["malwarebazaar_actor"] = _run_parallel({
                name: (lambda n=name: self.bazaar.query_signature(n))
                for name in sorted(actor_names)
            })

            if chainable:
                logger.info(f"Querying MalwareBazaar for group tooling: {chainable}")
                tasks = {
                    name: (lambda n=name: self.bazaar.query_signature(n))
                    for name in chainable
                }
                results["malwarebazaar_tooling"] = _run_parallel(tasks)
            else:
                results["malwarebazaar_tooling"] = {}
                logger.info(
                    "No chainable tooling — group uses only living-off-the-land binaries."
                )

        except Exception as e:
            logger.error(f"Error during group pivot: {str(e)[:100]}")

        return {"indicator": group_name, "type": "threat_group", "results": results}
 
    def pivot_software(self, name: str, deep: bool = False) -> dict:
        """
        Queries MalwareBazaar for samples matching a malware family name.
        Chains related sample hashes into the pivot queue for follow-on investigation.
        """
        logger.info(f"Starting software pivot for: {name[:50]}")
        results = {}
 
        try:
            bazaar_result = self.bazaar.query_signature(name)
            results["malwarebazaar"] = bazaar_result
 
            # Extract sample hashes for chaining — fixes bug where software
            # pivot samples were never queued for follow-on hash pivots
            samples = bazaar_result.get("samples", [])
            if samples:
                results["_chainable_hashes"] = [
                    s.get("sha256") for s in samples
                    if s.get("sha256") and s.get("sha256") != "unknown"
                ]
 
        except Exception as e:
            logger.error(f"Error during software pivot: {str(e)[:100]}")
 
        return {"indicator": name, "type": "software", "results": results}
 
    def pivot_cve(self, cve: str, deep: bool = False) -> dict:
        """
        A vulnerability rather than infrastructure: what it is, whether its
        exploitation is confirmed or forecast, and which hosts the feeds tie to it.

        The feed lookups are tag searches and live under their own keys. Under
        "threatfox" and "urlhaus" they would read as the CVE itself being listed,
        which is what those keys mean on every other pivot.
        """
        cve = normalize_cve(cve)
        logger.info(f"Starting CVE pivot for: {cve}")

        tasks = {
            "nvd": lambda: self.cve.query_nvd(cve),
            "kev": lambda: self.cve.query_kev(cve),
            "epss": lambda: self.cve.query_epss(cve),
            "otx": lambda: self.otx.query_indicator(cve, "cve"),
            "threatfox_tag": lambda: self.threatfox.query_tag(cve),
            "urlhaus_tag": lambda: self.urlhaus.query_malware_family(cve),
            "malwarebazaar_tag": lambda: self.bazaar.query_tag(cve),
        }
        results = _run_parallel(tasks, timeout=CVE_TIMEOUT)
        return {"indicator": cve, "type": "cve", "results": results}

    def pivot_email(self, email: str, deep: bool = False) -> dict:
        """
        Queries SpiderFoot for email address intelligence.
        Only runs SpiderFoot when deep=True. Returns empty otherwise.
        """
        logger.info(f"Starting email pivot for: {email[:50]}")
        results = {}
 
        if deep:
            try:
                results["spiderfoot"] = self.spiderfoot.query_email(email)
            except Exception as e:
                logger.error(f"Error during email pivot: {str(e)[:100]}")
        else:
            results["spiderfoot"] = {
                "source": "spiderfoot",
                "skipped": True,
                "reason": "SpiderFoot requires --deep flag. Re-run with --deep to enable."
            }
 
        return {"indicator": email, "type": "email", "results": results}
 
    def pivot_username(self, username: str, deep: bool = False) -> dict:
        """
        Queries SpiderFoot for username intelligence.
        Only runs SpiderFoot when deep=True. Returns empty otherwise.
        """
        logger.info(f"Starting username pivot for: {username[:50]}")
        results = {}
 
        if deep:
            try:
                results["spiderfoot"] = self.spiderfoot.query_username(username)
            except Exception as e:
                logger.error(f"Error during username pivot: {str(e)[:100]}")
        else:
            results["spiderfoot"] = {
                "source": "spiderfoot",
                "skipped": True,
                "reason": "SpiderFoot requires --deep flag. Re-run with --deep to enable."
            }
 
        return {"indicator": username, "type": "username", "results": results}
 
    def pivot_filename(self, filename: str, deep: bool = False) -> dict:
        """
        Queries VirusTotal and MalwareBazaar for samples matching a filename.
        """
        logger.info(f"Starting filename pivot for: {filename[:50]}")
 
        tasks = {
            "virustotal": lambda: self.vt.query_filename(filename),
            "malwarebazaar": lambda: self.bazaar.query_filename(filename),
        }
 
        results = _run_parallel(tasks)
        return {"indicator": filename, "type": "filename", "results": results}
 
    def screen(self, seed: str) -> dict:
        """
        Whether a candidate seed is worth a full pivot, without spending one.

        Deliberately cheap: DNS, passive DNS, OTX and the two abuse.ch feeds,
        and no VirusTotal, so a list of candidates costs no daily quota. Answers
        three questions: is there an origin to pivot to, are the neighbours leads
        or bystanders, and has somebody already mapped this.
        """
        validation = self.validate(seed)
        if not validation["valid"]:
            return {"indicator": seed, "verdict": "SKIP",
                    "reasons": [validation["reason"]]}

        indicator = validation["indicator"]
        itype = validation["type"]
        if itype not in ("ipv4", "domain"):
            return {"indicator": indicator, "type": itype, "verdict": "GO",
                    "reasons": [f"{itype} seeds are not screened on hosting"]}

        tasks = {
            "threatfox": lambda: self.threatfox.query_indicator(indicator, itype),
            "urlhaus": lambda: self.urlhaus.query_host(indicator),
            "otx": lambda: self.otx.query_indicator(
                indicator, "IPv4" if itype == "ipv4" else "domain"),
        }
        if itype == "domain":
            if live_dns_allowed(chained=False):
                tasks["dns"] = lambda: self.dns.query_domain(indicator)
            tasks["passivedns"] = lambda: self.passivedns.query_domain(indicator)
        else:
            tasks["passivedns"] = lambda: self.passivedns.query_ip(indicator)
        if self.dnsdb:
            tasks["dnsdb"] = (lambda: self.dnsdb.query_domain(indicator)) \
                if itype == "domain" else (lambda: self.dnsdb.query_ip(indicator))

        results = _run_parallel(tasks)
        reasons, blocking = [], False

        addresses = [a for a in ((results.get("dns") or {}).get("a") or [])
                     if is_routable_ip(a)]
        if itype == "ipv4":
            addresses = [indicator]
        behind_cdn = [a for a in addresses
                      if any(ipaddress.ip_address(a) in n for n in CDN_RANGES)]
        if addresses and len(behind_cdn) == len(addresses):
            reasons.append(
                f"resolves only to CDN edge ({', '.join(behind_cdn[:2])}), "
                "so no origin is reachable"
            )
            blocking = True

        # Current neighbours only: the question is who is here now, not who
        # ever was.
        records = list((results.get("passivedns") or {}).get("records") or [])
        records.extend((results.get("dnsdb") or {}).get("records") or [])
        neighbours = {
            (r.get("domain") or r.get("ip") or "").strip().lower()
            for r in records if last_seen_within(r)
        } - {"", indicator.lower()}
        if itype == "ipv4":
            if not neighbours:
                reasons.append("no current names on this address, nothing to chain")
                blocking = True
            elif len(neighbours) > SCREEN_TENANT_CEILING:
                reasons.append(
                    f"{len(neighbours)} current co-tenants, shared hosting: "
                    "neighbours are bystanders rather than leads"
                )
                blocking = True
            else:
                reasons.append(f"{len(neighbours)} current co-tenant(s), chainable")

        # Distinct authors, not pulse count. A bulk feed publishes one pulse per
        # day naming thousands of addresses, which would otherwise read as
        # thorough coverage of something nobody has examined.
        otx = results.get("otx") or {}
        pulses = otx.get("pulse_count")
        authors = {
            (p.get("author") or p.get("author_name") or "").strip()
            for p in (otx.get("pulses") or [])
        } - {""}
        independent = len(authors) if authors else pulses
        if isinstance(independent, int):
            spread = (f"{pulses} OTX pulse(s) from {len(authors)} author(s)"
                      if authors else f"{pulses} OTX pulse(s)")
            if independent >= SCREEN_PULSE_CEILING:
                reasons.append(f"{spread}, already mapped elsewhere")
                blocking = True
            else:
                reasons.append(f"{spread}, enumeration still open")

        threatfox = results.get("threatfox") or {}
        urlhaus = results.get("urlhaus") or {}
        listed = ""
        if threatfox.get("found"):
            listed = f"ThreatFox confidence {threatfox.get('max_confidence')}"
        elif urlhaus.get("found"):
            listed = "URLhaus"
        if listed:
            reasons.append(f"listed by {listed}, so a score will mean something")
        else:
            # Not blocking on its own: no listing cannot distinguish
            # undiscovered from unremarkable, which is weak rather than bad.
            reasons.append("no feed listing, so a quiet result will be unreadable")

        failed = sorted(n for n, p in results.items()
                        if isinstance(p, dict) and "error" in p)
        if failed:
            reasons.append(f"no data from {', '.join(failed)}")

        return {
            "indicator": indicator,
            "type": itype,
            "verdict": "SKIP" if blocking else ("GO" if listed else "WEAK"),
            "reasons": reasons,
            "current_neighbours": sorted(neighbours)[:10],
            "otx_pulses": pulses,
            "otx_authors": len(authors),
            "feed_listing": listed,
            "behind_cdn": bool(behind_cdn),
        }

    def run(self, seed: str, deep: bool = False, chained: bool = False) -> dict:
        """
        Validates the seed indicator and routes to the correct pivot method.
        Pass deep=True to enable SpiderFoot for email and username pivots, and
        chained=True for an indicator the chain reached rather than the analyst.
        """
        validation = self.validate(seed)
        if not validation["valid"]:
            return {"error": validation["reason"], "indicator": seed}
 
        indicator = validation["indicator"]
        indicator_type = validation["type"]
        port = validation.get("port")
 
        if indicator_type == "ipv4":
            return self.pivot_ip(indicator, deep=deep, port=port, chained=chained)
        elif indicator_type == "domain":
            return self.pivot_domain(indicator, deep=deep, port=port, chained=chained)
        elif indicator_type == "url":
            return self.pivot_url(indicator, deep=deep)
        elif indicator_type in {"md5", "sha1", "sha256"}:
            return self.pivot_hash(indicator, deep=deep)
        elif indicator_type == "threat_group":
            return self.pivot_group(indicator, deep=deep)
        elif indicator_type == "software":
            return self.pivot_software(indicator, deep=deep)
        elif indicator_type == "cve":
            return self.pivot_cve(indicator, deep=deep)
        elif indicator_type == "email":
            return self.pivot_email(indicator, deep=deep)
        elif indicator_type == "username":
            return self.pivot_username(indicator, deep=deep)
        elif indicator_type == "filename":
            return self.pivot_filename(indicator, deep=deep)
        else:
            return {"error": f"No pivot chain defined for type: {indicator_type}", "indicator": indicator}