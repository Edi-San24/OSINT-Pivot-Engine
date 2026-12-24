# config.py
# Global configuration for the OSINT Pivot Engine.
# All modules import from here. 

import logging
logging.getLogger().setLevel(logging.ERROR)

import os
from pathlib import Path
from dotenv import load_dotenv

# Paths resolve against this file, not the working directory — the MCP server
# runs as a subprocess with an arbitrary cwd, where relative paths fail
# silently rather than raising.
PROJECT_ROOT = Path(__file__).resolve().parent
MODEL_DIR = str(PROJECT_ROOT / "models")
DATA_DIR = str(PROJECT_ROOT / "data")
STIX_CACHE_PATH = str(PROJECT_ROOT / "data" / "enterprise-attack.json")

# Optional org profile. Absent means the relevance layer stays silent — see
# core/relevance.py for why silence beats a possibly stale answer.
ORG_PROFILE_PATH = str(PROJECT_ROOT / "org_profile.yaml")

load_dotenv(PROJECT_ROOT / ".env")

# API Keys
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
CENSYS_API_KEY = os.getenv("CENSYS_API_KEY", "")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
THREATFOX_API_KEY = os.getenv("THREATFOX_API_KEY", "")
MALWAREBAZAAR_API_KEY = os.getenv("THREATFOX_API_KEY")
OTX_API_KEY = os.getenv("OTX_API_KEY")

# Licensed sources. Their connectors are gitignored, so these read empty on any
# clone and the engine skips them — see the guarded imports in core/executor.py.
DOMAINTOOLS_API_USERNAME = os.getenv("DOMAINTOOLS_API_USERNAME", "")
DOMAINTOOLS_API_KEY = os.getenv("DOMAINTOOLS_API_KEY", "")
DNSDB_API_KEY = os.getenv("DNSDB_API_KEY", "")

# SpiderFoot is a self-hosted service rather than a hosted API, so this is a
# URL and not a key. Previously hardcoded in the connector, which meant the
# setup wizard had nothing to write to.
SPIDERFOOT_URL = os.getenv("SPIDERFOOT_URL", "http://127.0.0.1:5001")

# Where the setup wizard writes collected credentials.
ENV_PATH = str(PROJECT_ROOT / ".env")

# Single source of truth for the version string. The CLI banner, the help
# header, and the MCP server declaration all read it from here.
VERSION = "1.4.0"

# VirusTotal's request rate, which is what paces a pivot chain: one lookup per
# pivot. The free tier is 4 a minute, so a chain spends 15s between pivots
# waiting. A paid key is far higher and raising this is the difference between a
# paced chain and a fast one. Set to 0 to disable pacing entirely, which trades
# the wait for refusals that cost you the source.
VIRUSTOTAL_PER_MINUTE = int(os.getenv("VIRUSTOTAL_PER_MINUTE", "4"))

#Agent settings
MAX_PIVOT_DEPTH = 3 # Amount of pivots the agent can make 
MAX_RESULTS_PER_SOURCE = 10

# Model that picks the next pivot when the planner is on. A decision is one
# choice from a short list, so the smallest current model is enough.
PIVOT_PLANNER_MODEL = os.getenv("PIVOT_PLANNER_MODEL", "claude-haiku-5-5")

# The DNS wildcard check sends a random name to the target's own zone, where its
# operator can see it, so it runs only when this is set to 1.
DNS_WILDCARD_PROBE = os.getenv("DNS_WILDCARD_PROBE", "0") == "1"

# Live DNS reaches the nameservers that answer for a name or address, and their
# operator can see who asked and when. "seed" resolves only the seed and a seed
# URL's host, "all" every pivot, "off" nothing. Any other value means "seed".
LIVE_DNS = os.getenv("LIVE_DNS", "seed").strip().lower()
if LIVE_DNS not in ("seed", "all", "off"):
    LIVE_DNS = "seed"

# Before each pick the chain asks ThreatFox and URLhaus about the candidates at
# the front of its queue and takes listed ones first, so freshly planted records
# cannot crowd out infrastructure a feed already knows. "off" skips the check.
CANDIDATE_FEED_CHECK = os.getenv("CANDIDATE_FEED_CHECK", "on").strip().lower() != "off"

# Pivots one MCP server process runs in total before it refuses more. Its caller
# is a model reading investigation text, which injected text could set looping.
try:
    MCP_MAX_PIVOTS = max(1, int(os.getenv("MCP_MAX_PIVOTS", "75")))
except ValueError:
    MCP_MAX_PIVOTS = 75

# Output settings
DEFAULT_OUTPUT_FORMAT = "terminal" # options: terminal, json, csv
