# connectors/onion.py
# Dark web search connector for the OSINT Pivot Engine.

import logging
import threading
import time
import urllib.parse

import requests
from playwright.sync_api import sync_playwright
from config import MAX_RESULTS_PER_SOURCE

logger = logging.getLogger(__name__)

# Kept under core.executor.REQUEST_TIMEOUT so the fan-out timeout is the
# outer bound and this connector fails on its own first.
BROWSER_TIMEOUT_MS = 10000
PAGE_TIMEOUT_MS = 8000

# The Tor Project's own list of current exit addresses. Deciding Tor from it,
# never from hostnames, keeps the verdict out of the hands of whoever names a
# host. Cached so an investigation asks for it at most every few hours.
TOR_EXIT_LIST_URL = "https://check.torproject.org/torbulkexitlist"
TOR_EXIT_TTL_SECONDS = 3 * 3600
TOR_EXIT_TIMEOUT = 15
_tor_exits = {"fetched": 0.0, "addresses": None}
_tor_lock = threading.Lock()


def _fetch_exit_list() -> str:
    response = requests.get(TOR_EXIT_LIST_URL, timeout=TOR_EXIT_TIMEOUT)
    response.raise_for_status()
    return response.text


def exit_addresses() -> frozenset:
    """
    Current Tor exit addresses, from cache while fresh. A failed refresh keeps
    the cached copy; with no copy at all it raises, so an unanswered question is
    never read as "not an exit".
    """
    with _tor_lock:
        cached = _tor_exits["addresses"]
        if cached is not None and time.time() - _tor_exits["fetched"] < TOR_EXIT_TTL_SECONDS:
            return cached
        try:
            addresses = frozenset(line.strip() for line in _fetch_exit_list().splitlines()
                                  if line.strip() and not line.startswith("#"))
            if not addresses:
                raise ValueError("the Tor exit list came back empty")
        except Exception:
            if cached is not None:
                logger.warning("Tor exit list refresh failed; using the cached copy.")
                return cached
            raise
        _tor_exits.update(fetched=time.time(), addresses=addresses)
        return addresses


class OnionConnector:
    """
    Dark web search connector using Playwright headless browser.
    Queries Ahmia dark web search engine with full JavaScript execution.
    """

    def __init__(self):
        pass

    def tor_exit(self, ip: str) -> dict:
        """Whether an address is a current Tor exit, by the Tor Project's list."""
        try:
            listed = ip.strip() in exit_addresses()
        except Exception as e:
            return {"indicator": ip, "source": "tor_exit_list", "error": str(e)[:200]}
        return {"indicator": ip, "source": "tor_exit_list", "listed": listed}

    def search(self, indicator: str) -> dict:
        """
        Searches Ahmia for dark web references to an indicator.
        Uses headless Chromium to execute JavaScript and parse results.
        """
        logger.info(f"Searching dark web indexes for: {indicator[:50]}")

        try:
            with sync_playwright() as p:
                # Launch and per-page defaults both need bounding. The page
                # loads below were already capped, but an unbounded launch or a
                # default-timeout action could hang the thread indefinitely,
                # which stalled whole pivots for tens of minutes.
                browser = p.chromium.launch(headless=True, timeout=BROWSER_TIMEOUT_MS)
                page = browser.new_page()
                page.set_default_timeout(PAGE_TIMEOUT_MS)

                page.goto("https://ahmia.fi/", wait_until="networkidle",
                          timeout=PAGE_TIMEOUT_MS)
                page.fill("input#id_q", indicator)
                page.press("input#id_q", "Enter")
                page.wait_for_load_state("networkidle", timeout=PAGE_TIMEOUT_MS)


                results = []
                items = page.query_selector_all("li.result")[:MAX_RESULTS_PER_SOURCE]

                for item in items:
                    title_el = item.query_selector("h4")
                    link_el = item.query_selector("a")
                    snippet_el = item.query_selector("p")

                    title = title_el.inner_text() if title_el else "unknown"
                    raw_link = link_el.get_attribute("href") if link_el else ""
                    snippet = snippet_el.inner_text() if snippet_el else "unknown"

                    onion_url = "unknown"
                    if "redirect_url=" in raw_link:
                        parsed = urllib.parse.urlparse(raw_link)
                        params = urllib.parse.parse_qs(parsed.query)
                        onion_url = params.get("redirect_url", ["unknown"])[0]

                    if ".onion" in onion_url:
                        results.append({
                            "title": title.strip(),
                            "onion_url": onion_url,
                            "snippet": snippet.strip(),
                            "engine": "ahmia"
                        })

                browser.close()

                return {
                    "indicator": indicator,
                    "source": "dark_web_search",
                    "result_count": len(results),
                    "results": results
                }

        except Exception as e:
            return {"error": str(e), "indicator": indicator, "source": "dark_web_search"}