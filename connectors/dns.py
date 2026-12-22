# connectors/dns.py
# Live DNS — current resolution and wildcard behaviour, which passive DNS cannot show.

import logging
import random
import re
import string

import dns.resolver
import dns.reversename

import config

logger = logging.getLogger(__name__)

# Per-query and total budget. Kept well inside core.executor.REQUEST_TIMEOUT so
# an unresponsive authoritative server fails here first.
QUERY_TIMEOUT = 4
QUERY_LIFETIME = 6

RECORD_TYPES = ("A", "AAAA", "CNAME", "NS", "MX")

# TXT is fetched apart from the types above. Those all hold names, which get a
# trailing dot stripped; TXT holds free text that may legitimately end in one.

# Random label length for the wildcard probe. Long enough that a collision with
# a real host is not a practical concern.
PROBE_LABEL_LENGTH = 16


def _unquote(value: str) -> str:
    """
    The original text of a TXT record.

    It arrives quoted, and one longer than 255 bytes arrives as several quoted
    strings that have to be joined back together. A value with no quotes at all
    is returned unchanged.
    """
    parts = re.findall(r'"([^"]*)"', value)
    return "".join(parts) if parts else value


def parse_spf(txt_records: list[str]) -> dict:
    """
    The addresses an SPF record authorises, kept apart from the terms that only
    name somebody else.

    `ip4:` and `ip6:` name hosts the domain's operator controls, published by
    the operator, and no free source reports them as infrastructure. `include:`
    and `redirect=` point at another domain's SPF, which for most senders is a
    mail provider shared with thousands of others, so they are recorded and
    never treated as indicators.

    A CIDR term is kept apart from a bare address: the two are not
    interchangeable on a blocklist, and only the single address is a host
    worth pivoting on.
    """
    # Unquoted again here, not only in the caller. Handed a record still in its
    # wire form, a quote-sensitive match would find no SPF and report absence
    # rather than a parse it could not do.
    text = [_unquote(t) for t in txt_records]
    record = next((t for t in text if t.lower().startswith("v=spf1")), "")
    if not record:
        return {"present": False}

    addresses, ranges, ipv6, providers = [], [], [], []
    for term in record.split():
        lowered = term.lower()
        if lowered.startswith("ip4:"):
            value = term[4:]
            (ranges if "/" in value else addresses).append(value)
        elif lowered.startswith("ip6:"):
            # Grouped without splitting ranges out, since nothing here pivots
            # on an IPv6 address yet.
            ipv6.append(term[4:])
        elif lowered.startswith("include:"):
            providers.append(term[8:])
        elif lowered.startswith("redirect="):
            providers.append(term[9:])

    return {
        "present": True,
        "record": record,
        "ipv4": sorted(set(addresses)),
        "ipv4_ranges": sorted(set(ranges)),
        "ipv6": sorted(set(ipv6)),
        "provider_references": sorted(set(providers)),
    }


class DNSConnector:
    """
    Connector for live DNS lookups.
    No API key required. Reports what a name resolves to right now, plus
    whether its zone answers for any label at all.
    """

    def __init__(self):
        # Built on first use, and again after a failure. Building one reads the
        # system's nameservers, and a machine that briefly has none would
        # otherwise lose the whole engine at import rather than a few lookups.
        self.resolver = None

    def _system_resolver(self):
        """The system resolver, built when first needed."""
        if self.resolver is None:
            resolver = dns.resolver.Resolver()
            resolver.timeout = QUERY_TIMEOUT
            resolver.lifetime = QUERY_LIFETIME
            self.resolver = resolver
        return self.resolver

    def _query(self, name: str, rtype: str) -> list[str] | None:
        """Records of one type. Empty when the name has none, None when no answer came."""
        try:
            answers = self._system_resolver().resolve(name, rtype)
            return sorted(str(r).rstrip(".") for r in answers)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except Exception:
            # A timeout or a failing nameserver says nothing about the name.
            return None

    def _query_txt(self, name: str) -> list[str] | None:
        """TXT records with their wire quoting removed, or None when no answer came."""
        try:
            return sorted(_unquote(str(r)) for r in self._system_resolver().resolve(name, "TXT"))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except Exception:
            return None

    def _zone_apex(self, domain: str) -> str | None:
        """
        The closest enclosing zone. Needed because a wildcard is a property of
        the zone, and a probe under the wrong name misses it: *.example.com
        answers for one label, so probing under a subdomain finds nothing.
        """
        try:
            return str(dns.resolver.zone_for_name(domain)).rstrip(".") or None
        except Exception:
            return None

    def _wildcard(self, domain: str) -> dict:
        """
        Resolves a random label under the zone apex. If it answers, the zone
        takes any name and the specific hostname is not a durable indicator —
        blocking has to happen at the apex instead.
        """
        apex = self._zone_apex(domain)
        if not apex:
            return {"checked": False, "reason": "zone apex could not be determined"}

        label = "".join(random.choices(string.ascii_lowercase + string.digits,
                                       k=PROBE_LABEL_LENGTH))
        probe = f"{label}.{apex}"
        addresses = self._query(probe, "A")
        if addresses is None:
            return {"checked": False, "reason": "probe did not answer", "zone_apex": apex}

        return {
            "checked": True,
            "zone_apex": apex,
            "is_wildcard": bool(addresses),
            "probe": probe,
            "probe_resolved_to": addresses,
        }

    def query_domain(self, domain: str, probe_wildcard: bool | None = None) -> dict:
        """
        Resolves a domain live. The zone's wildcard check runs only when enabled,
        by argument or config.DNS_WILDCARD_PROBE, since its random name reaches
        the zone's own nameservers. Records are current state only;
        core.passivedns covers history.
        """
        if probe_wildcard is None:
            probe_wildcard = config.DNS_WILDCARD_PROBE
        try:
            records = {rtype: self._query(domain, rtype) for rtype in RECORD_TYPES}
            unanswered = sorted(rtype for rtype, found in records.items() if found is None)
            if len(unanswered) == len(RECORD_TYPES):
                return {"error": "no DNS answer for any record type", "indicator": domain,
                        "source": "dns"}
            addresses = [records[rtype] for rtype in ("A", "AAAA", "CNAME")]
            # Unknown, not False, when an address lookup went unanswered: a name
            # that timed out has not been shown not to resolve.
            resolves = (True if any(addresses) else
                        None if any(found is None for found in addresses) else False)
            records = {rtype: found or [] for rtype, found in records.items()}
            txt = self._query_txt(domain)
            if txt is None:
                unanswered.append("TXT")
                txt = []

            result = {
                "indicator": domain,
                "type": "domain",
                "source": "dns",
                "resolves": resolves,
                "a": records["A"],
                "aaaa": records["AAAA"],
                "cname": records["CNAME"],
                "nameservers": records["NS"],
                "mx": records["MX"],
                "txt": txt,
                "spf": parse_spf(txt),
                "unanswered": unanswered,
            }

            # Only meaningful for a name that answers; a dead domain tells us
            # nothing about its zone.
            if resolves is None:
                result["wildcard"] = {"checked": False, "reason": "lookup did not answer"}
            elif not resolves:
                result["wildcard"] = {"checked": False, "reason": "domain does not resolve"}
            elif not probe_wildcard:
                result["wildcard"] = {"checked": False, "reason": "wildcard probe off"}
            else:
                result["wildcard"] = self._wildcard(domain)
            return result

        except Exception as e:
            logger.error(f"DNS query failed for '{domain}': {str(e)[:100]}")
            return {"error": str(e)[:200], "indicator": domain, "source": "dns"}

    def query_ip(self, ip: str) -> dict:
        """
        Reverse lookup for an IP. The PTR name often identifies the hosting
        tenant outright, which separates a customer box from attacker rented
        infrastructure.
        """
        try:
            pointer = dns.reversename.from_address(ip)
            names = self._query(str(pointer), "PTR")
            if names is None:
                return {"error": "reverse lookup did not answer", "indicator": ip,
                        "source": "dns"}
            return {
                "indicator": ip,
                "type": "ipv4",
                "source": "dns",
                "ptr": names,
                "has_reverse": bool(names),
            }
        except Exception as e:
            logger.error(f"Reverse DNS failed for '{ip}': {str(e)[:100]}")
            return {"error": str(e)[:200], "indicator": ip, "source": "dns"}
