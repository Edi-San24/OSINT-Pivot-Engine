# connectors/rdap.py
# Registration lookups: RDAP first, the structured replacement for port-43 WHOIS,
# and WHOIS as the fallback for registries RDAP does not answer for.

import logging
import threading
import time

import requests
import whois

from core.detector import registrable_domain

logger = logging.getLogger(__name__)

# IANA's bootstrap registry maps each TLD to its authoritative RDAP server.
# Resolved here rather than through a redirect service like rdap.org, so no
# third party sits in the path.
BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"

REQUEST_TIMEOUT = 10

# Seconds before a bootstrap that failed to load is tried again, so one network
# blip does not leave a long-lived process without RDAP.
BOOTSTRAP_RETRY = 300

# Dates RDAP reports as events, mapped to the field names the WHOIS connector
# already returns so either source is a drop-in for the other.
EVENT_FIELDS = {
    "registration": "creation_date",
    "expiration": "expiration_date",
    "last changed": "updated_date",
}


class RDAPConnector:
    """
    Connector for RDAP domain registration lookups.
    No API key required. Returns registrar, dates, nameservers and DNSSEC
    state as structured JSON rather than free text needing a regex parse.
    """

    def __init__(self):
        self._services = None  # tld -> base url, loaded on first use
        self._failed_at = None
        self._lock = threading.Lock()

    def _bootstrap(self) -> dict | None:
        """
        The IANA TLD-to-server map, loaded once. None when it could not be
        loaded: that is an unanswered question, not a map without servers, so
        it is retried after BOOTSTRAP_RETRY seconds. Concurrent first lookups
        wait for the one load.
        """
        with self._lock:
            if self._services is not None:
                return self._services
            if self._failed_at is not None and time.monotonic() - self._failed_at < BOOTSTRAP_RETRY:
                return None
            services = {}
            try:
                response = requests.get(BOOTSTRAP_URL, timeout=REQUEST_TIMEOUT)
                response.raise_for_status()
                for tlds, urls in response.json().get("services", []):
                    if not urls:
                        continue
                    for tld in tlds:
                        services[tld.lower()] = urls[0].rstrip("/")
            except Exception as e:
                logger.error(f"RDAP bootstrap failed: {str(e)[:100]}")
            if not services:
                self._failed_at = time.monotonic()
                return None
            logger.info(f"RDAP bootstrap loaded {len(services)} TLDs.")
            self._services = services
            return services

    def _server_for(self, domain: str, services: dict) -> str | None:
        """Authoritative RDAP base URL for a domain's TLD, or None."""
        labels = domain.lower().strip(".").split(".")
        # Longest suffix first, so multi-label delegations win over the bare TLD.
        for i in range(len(labels)):
            suffix = ".".join(labels[i:])
            if suffix in services:
                return services[suffix]
        return None

    @staticmethod
    def _vcard(entity: dict, field: str) -> str:
        """Pulls one field out of an entity's jCard, which is nested positionally."""
        for item in (entity.get("vcardArray") or [None, []])[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == field:
                value = item[3]
                if isinstance(value, list):
                    # Addresses arrive as an array of components.
                    return ", ".join(str(v) for v in value if v)
                return str(value)
        return ""

    def _registrar(self, entities: list) -> str:
        for entity in entities or []:
            if "registrar" in (entity.get("roles") or []):
                return self._vcard(entity, "fn") or entity.get("handle", "unknown")
        return "unknown"

    def _country(self, entities: list) -> str:
        # Registrant contacts are usually redacted post-GDPR, so this is often
        # absent. Registrar address is a weaker but sometimes present signal.
        for role in ("registrant", "administrative", "registrar"):
            for entity in entities or []:
                if role in (entity.get("roles") or []):
                    address = self._vcard(entity, "adr")
                    if address:
                        return address.split(",")[-1].strip() or "unknown"
        return "unknown"

    def _parse(self, data: dict, domain: str) -> dict:
        entities = data.get("entities") or []

        parsed = {
            "indicator": domain,
            "type": "domain",
            "source": "rdap",
            "registrar": self._registrar(entities),
            "creation_date": "unknown",
            "expiration_date": "unknown",
            "updated_date": "unknown",
            "nameservers": [
                ns.get("ldhName", "") for ns in data.get("nameservers") or []
                if ns.get("ldhName")
            ],
            "country": self._country(entities),
            # RDAP exposes these; port-43 WHOIS mostly does not.
            "statuses": data.get("status") or [],
            "dnssec": bool((data.get("secureDNS") or {}).get("delegationSigned")),
        }

        for event in data.get("events") or []:
            field = EVENT_FIELDS.get((event.get("eventAction") or "").lower())
            if field and event.get("eventDate"):
                parsed[field] = str(event["eventDate"])[:10]

        return parsed

    @staticmethod
    def _candidates(domain: str) -> list[str]:
        """
        The name as given, then progressively stripped toward the registrable
        domain.

        Registries hold records for registrable domains, not hostnames, so
        app.dinkfoundry.com returns 404 while dinkfoundry.com is a live
        Namecheap registration. Querying only the full name reported registered
        domains as unregistered whenever the seed was a subdomain, and the agent
        then explained the phantom discrepancy as possible "deliberate
        obfuscation".
        """
        name = domain.lower().strip(".")
        registrable = registrable_domain(name)
        if name != registrable and not name.endswith("." + registrable):
            return [name]
        labels = name.split(".")
        # Stops at the registrable domain, so a registry is never asked about
        # one of its own suffixes.
        depth = len(registrable.split("."))
        return [".".join(labels[i:]) for i in range(len(labels) - depth + 1)]

    def query_domain(self, domain: str) -> dict:
        """
        Queries the authoritative RDAP server for a domain.
        Returns an error dict when the TLD has no RDAP service or the lookup
        fails, so the caller can fall back to WHOIS.
        """
        services = self._bootstrap()
        if services is None:
            return {
                "error": "RDAP bootstrap could not be loaded, so the TLD's server is unknown",
                "indicator": domain,
                "source": "rdap",
            }
        server = self._server_for(domain, services)
        if not server:
            return {
                "error": "No RDAP service published for this TLD",
                "indicator": domain,
                "source": "rdap",
            }

        candidates = self._candidates(domain)
        try:
            for candidate in candidates:
                response = requests.get(
                    f"{server}/domain/{candidate}",
                    headers={"Accept": "application/rdap+json"},
                    timeout=REQUEST_TIMEOUT,
                )

                # Any client error means this name is not the one the registry
                # holds — 404 for absent, 400 for a label it will not parse at
                # all, which is what cloud subdomain hosts like
                # pub-<hash>.r2.dev return. Either way the parent is still worth
                # trying; raising here aborted the walk on the first candidate
                # and left the registration date empty.
                if 400 <= response.status_code < 500:
                    continue

                response.raise_for_status()
                parsed = self._parse(response.json(), domain)
                if candidate != domain:
                    # The registration belongs to the parent, not the seed.
                    parsed["registrable_domain"] = candidate
                return parsed

            return {
                "indicator": domain,
                "type": "domain",
                "source": "rdap",
                "registrar": "unknown",
                "creation_date": "unknown",
                "expiration_date": "unknown",
                "updated_date": "unknown",
                "nameservers": [],
                "country": "unknown",
                "statuses": [],
                "dnssec": False,
                "queried": candidates,
                "note": (
                    "Not registered, or removed from the registry. Checked "
                    f"{len(candidates)} name(s) up to the registrable domain."
                ),
            }

        except Exception as e:
            logger.error(f"RDAP query failed for '{domain}': {str(e)[:100]}")
            return {"error": str(e)[:200], "indicator": domain, "source": "rdap"}


class WHOISConnector:
    """
    Connector for WHOIS domain registration lookups.
    No API key required.
    """

    def __init__(self):
        pass

    def query_domain(self, domain: str) -> dict:
        """
        Queries WHOIS for domain registration data.
        Returns registrar, creation date and nameservers.
        """
        try:
            w = whois.whois(domain)

            def parse_date(val):
                if isinstance(val, list):
                    val = val[0]
                return str(val)[:10] if val else "unknown"

            return {
                "indicator": domain,
                "type": "domain",
                "source": "whois",
                "registrar": w.get("registrar", "unknown"),
                "creation_date": parse_date(w.get("creation_date")),
                "expiration_date": parse_date(w.get("expiration_date")),
                "nameservers": w.get("name_servers", []),
                "country": w.get("country", "unknown"),
            }

        except Exception as e:
            error_str = str(e)
            if "No match for" in error_str or "NOT FOUND" in error_str.upper():
                return {
                    "indicator": domain,
                    "type": "domain",
                    "source": "whois",
                    "registrar": "unknown",
                    "creation_date": "unknown",
                    "expiration_date": "unknown",
                    "nameservers": [],
                    "country": "unknown",
                    "note": "Domain not found in WHOIS registry — may be expired, deleted, or unregistered."
                }
            return {"error": error_str[:200], "indicator": domain, "source": "whois"}
