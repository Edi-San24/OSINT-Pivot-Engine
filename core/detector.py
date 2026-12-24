# core/detector.py
import logging
import re

logger = logging.getLogger(__name__)

KNOWN_MALWARE_FAMILIES = {
    # Top RATs 2025-2026
    "remcos", "asyncrat", "xworm", "quasarrat", "njrat", "dcrat",
    "nanocore", "darkcomet", "imminent monitor", "purecrypter",
    "warzone rat", "netwire", "gh0st rat", "androrat", "bifrost",
    "havoc", "havoc c2",

    # Top stealers 2025-2026
    "lumma", "lummastealer", "vidar", "redline", "raccoon", "azorult",
    "formbook", "agentesla", "snakekeylogger", "acreed", "katana",
    "aurora stealer", "titan stealer", "rhadamanthys", "meduza",
    "whitesnake", "stealc", "mystic stealer",

    # Ransomware
    "wannacry", "lockbit", "ryuk", "conti", "darkside", "revil",
    "blackcat", "alphv", "magniber", "hive", "blackbasta", "akira",
    "cl0p", "medusa", "play", "royal", "rhysida", "hunters",
    "dark angels", "genielocker", "ransomexx", "qilin", "agenda ransomware",

    # Loaders and droppers
    "emotet", "trickbot", "qakbot", "icedid", "bazarloader",
    "gootloader", "hancitor", "ursnif", "dridex", "smokeloader",
    "systembc", "amadey", "guloader", "dbatloader", "modiloader",
    "privateloader", "nullzereptool",

    # Backdoors and implants
    "cobalt strike", "cobaltstrike", "mimikatz", "meterpreter",
    "metasploit", "sliver", "brute ratel", "bruteratel",
    "blindingcan", "hoplight", "fatcash", "keyplug", "vshell",
    "zimreaper", "carbanak", "fin7 toolset", "powersploit",
    "empire", "covenant", "deimos",

    # AI-powered and emerging threats 2025-2026
    "fraudgpt", "wormgpt", "jadepuffer", "agentforger",
    "promptflux", "promptsteal", "nullzereptool",

    # Cryptominers
    "xmrig", "lemon duck", "kinsing",

    # Wipers
    "hermetic wiper", "whispergate", "industroyer", "apostle",
    "caddywiper", "orcshred",

    # PhaaS kits
    "evilproxy", "tycoon 2fa", "modlishka", "evilginx",
    "greatness", "caffeine",

    # Android and mobile
    "craxsrat", "spynote", "ahrat", "flubot", "sharkbot",
    "vultur", "hook", "brasdex",

    # Nation-state tooling
    "snake", "turla", "carbon", "uroburos", "sunburst",
    "teardrop", "raindrop", "goldmax", "sibot", "hoplight",
    "typeframe", "artfulpie",

    # Botnets
    "mirai", "botnet", "mozi", "meris", "dark iot",
}

# Its own set because core.hacktivist uses it as a roster — a name here is a
# known crew before any reporting is read. Folded into KNOWN_THREAT_GROUPS, so
# detection treats them like any other actor name.
HACKTIVIST_GROUPS = {
    "killnet", "cybervolk", "shinyhunters", "handala", "noname057",
    "anonsudan", "ghostsec", "sylhet", "arvinclub", "siegedsec",
    "cyberav3ngers", "usersec", "anonymousrussia", "phoenix", "zarya",
    "cyberarmyofrussia", "solntsepek", "twelve", "beregini",
    "predatorysparrow", "tengriteam", "moroccanblackcyberarmy", "stucx",
    "mysteriousteam", "keymous", "eagleteam", "lulzsec", "darkstorm",
    # Space-stripped, so "Cyber Toufan" and "Dark Storm Team" match too.
    "cybertoufan", "cybertoufanalaqsa", "darkstormteam", "anonymoussudan",
    "holyleague", "indohaxsec", "rippersec", "mrhamza", "zpentest",
    "sylhetgang", "keymousplus", "itarmyofukraine",
}

# Single-token actor names, matched case-insensitively like the families above.
# Detection needs only single tokens here: multi-word names are caught by the
# whitespace rule in detect_type and APT28/TA505/UNC2452 by ACTOR_DESIGNATOR. A
# bare word is all that is left, and it is indistinguishable from a username.
# Multi-word names are listed space-stripped where scoring must know them as
# actors, since an unknown name counts only the pulses that call it one.
#
# Names also in KNOWN_MALWARE_FAMILIES resolve as software, since that is checked
# first. Intended — for Akira the family and the crew share a name.
KNOWN_THREAT_GROUPS = {
    # ATT&CK-profiled actors whose names are one word
    "lazarus", "sandworm", "kimsuky", "andariel", "gamaredon", "oilrig",
    "menupass", "patchwork", "leviathan", "naikon", "machete", "silence",
    "strider", "suckfly", "sowbug", "thrip", "winnti", "zirconium",
    "equation", "axiom", "cleaver", "confucius", "darkhotel", "darkhydrus",
    "darkvishnya", "dragonfly", "dragonok", "evilnum", "gallmaker",
    "gelsemium", "higaisa", "honeybee", "inception", "ke3chang",
    "lazyscripter", "leafminer", "malteiro", "metador", "moafee", "mofang",
    "molerats", "oceanlotus", "orangeworm", "promethium", "rancor", "rocke",
    "sidecopy", "sidewinder", "taidoor", "whitefly", "windigo", "windshift",
    "wirte", "blacktech", "bitter", "chimera", "coreid", "elderwood",
    "indrik", "poseidon", "silverterrier", "tortoiseshell", "aoqin",

    # Ransomware crews, mostly absent from ATT&CK
    "lynx", "ransomhub", "blacksuit", "cactus", "cloak", "everest",
    "hellcat", "interlock", "kairos", "sarcoma", "spacebears", "termite",
    "trigona", "vanhelsing", "embargo", "fog", "helldown", "braincipher",
    "nitrogen", "rhysida", "funksec", "safepay", "silentransomgroup",

    # Aliases shaped like a handle rather than a designator, so no pattern can
    # reach them without also claiming every username ending in digits.
    "irn2", "karmabelow80", "lorec53",

    # Mandiant's TEMP.<Word> scheme parses as label.tld and would otherwise be
    # read as a domain. Listed rather than patterned: `temp\.[a-z]+` would claim
    # temp.com and temp.io too, and detection is case-insensitive so the capital
    # cannot be the discriminator.
    "temp.hex", "temp.isotope", "temp.jumper", "temp.mixmaster",
    "temp.periscope", "temp.reaper", "temp.veles", "temp.zagros",

    # Punctuation no pattern should chase, so they are named directly.
    "lapsus$", "dev#popper", "admin@338",

} | HACKTIVIST_GROUPS

# Naming conventions rather than names, so a pattern covers actors no list keeps
# up with. Each alternative is one vendor's scheme with that scheme's own digit
# count, so short handles are not swept up: APT1 and FIN7 are real, "ta5" and
# "g1" are likelier to be usernames. Verified against every group name and alias
# in the shipped ATT&CK bundle.
ACTOR_DESIGNATOR = re.compile(
    r"^(?:"
    r"(?:apt|fin)[\s\-._]?\d{1,3}"                     # APT1, APT28, FIN7
    r"|apt[\s\-._]?[a-z][\s\-._]?\d{1,3}"              # APT-C-36, APT-Q-98
    r"|t[\s\-._]?apt[\s\-._]?\d{1,3}"                  # T-APT-04, T-APT-17
    r"|(?:ta|unc|temp|storm|dev|utg)[\s\-._]?\d{3,5}"  # TA505, UNC2452, Storm-0558
    r"|tag[\s\-._]?\d{2,4}"                            # TAG-22, TAG-144
    r"|(?:tg|uac|hive)[\s\-._]?\d{4}"                  # TG-3390, UAC-0056, HIVE0154
    r"|itg[\s\-._]?\d{2,3}"                            # ITG07, ITG18
    r"|group[\s\-._]?\d{1,3}"                          # Group5, Group123
    r"|g\d{4}"                                         # ATT&CK group IDs, G0016
    r")[a-z]?$",
    re.IGNORECASE,
)

# CrowdStrike names an actor <ADJECTIVE> <ANIMAL>. The animal carries an
# attribution in their scheme; what that attribution is stays out of here,
# since this engine does triage and restating a vendor's country claim in a
# detector would publish an assertion nothing in the code establishes.
#
# A pattern rather than a roster, because the scheme is stable and the roster
# is not: new names arrive faster than a list is maintained, and the animal is
# the part that identifies the scheme.
#
# The whitespace rule below already routes these to threat_group, so this
# settles the confidence rather than the type. Two tokens exactly, since a
# longer phrase ending in one of these words is likelier to be prose.
CROWDSTRIKE_ANIMALS = (
    "bear", "panda", "kitten", "chollima", "tiger", "crane", "buffalo",
    "leopard", "hawk", "wolf", "lynx", "ocelot", "jackal", "spider",
)

# Adjectives that make these animals into ordinary zoology rather than an
# actor name. Without them "polar bear" and "red panda" read as recognised
# designators.
#
# A deny-list is maintainable here where a roster of actor names is not, and
# the asymmetry is the whole argument for it: vendors coin new adversary
# adjectives continuously, while the set of common English animal descriptors
# is effectively closed. "golden" is deliberately absent, since GoldenJackal
# is a tracked actor.
ZOOLOGICAL_ADJECTIVES = {
    "polar", "brown", "black", "grizzly", "sun", "sloth", "spectacled",
    "red", "giant", "bengal", "siberian", "sumatran", "white", "tasmanian",
    "sandhill", "whooping", "paper", "water", "cape", "african", "american",
    "wild", "snow", "clouded", "amur", "sea", "sparrow", "night", "grey",
    "gray", "timber", "arctic", "maned", "dire", "canada", "eurasian",
    "iberian", "side", "striped", "jumping", "house", "camel", "crab",
    "funnel", "huntsman", "recluse", "bob", "great", "greater", "lesser",
    "common", "cave", "teddy",
    # Scheme animals used as descriptors of another animal. "wolf spider" and
    # "crane fly" are zoology; no vendor names an adversary by pairing two of
    # its own animals.
    "wolf", "crane", "tiger", "bird", "cat", "dog", "horse",
}

CROWDSTRIKE_ACTOR = re.compile(
    r"^(?P<adjective>[a-z][a-z'\-]*)\s+(?:" + "|".join(CROWDSTRIKE_ANIMALS) + r")$",
    re.IGNORECASE,
)


def _is_crowdstrike_actor(seed: str) -> bool:
    """
    Whether a seed matches CrowdStrike's naming scheme rather than describing
    an animal.

    A miss here costs the confidence label and nothing else: the whitespace
    rule still routes the seed to threat_group, so a real designator wrongly
    excluded is investigated exactly as before.
    """
    match = CROWDSTRIKE_ACTOR.match(seed)
    if not match:
        return False
    return match.group("adjective").lower() not in ZOOLOGICAL_ADJECTIVES

_WHITESPACE = re.compile(r"\s")

# Some crews style their handle with a parenthesised suffix. No other type takes
# that shape, and the rosters list the handle alone.
SUFFIXED_NAME = re.compile(r"^(?P<stem>[A-Za-z][A-Za-z0-9._\-]*)\((?P<suffix>[A-Za-z0-9]+)\)$")


def actor_stem(name: str) -> str:
    """A name lowercased and without a parenthesised suffix, as the rosters list it."""
    name = name.strip()
    suffixed = SUFFIXED_NAME.match(name)
    return (suffixed.group("stem") if suffixed else name).lower()

# ThreatFox publishes C2s as host:port, which is what a copy from its browse
# page pastes. Neither the ipv4 nor the domain pattern accepts a port, so the
# form is matched here and split to the host.
HOST_PORT = re.compile(r"^(?P<host>[^\s:/]+):(?P<port>\d{1,5})$")

# The Public Suffix List's ICANN section, from the package's bundled snapshot,
# so no lookup touches the network. Registries index names registered under
# ICANN suffixes; a hosting platform's private suffix is not a registry, so
# foo.vercel.app still resolves to vercel.app.
try:
    from publicsuffixlist import PublicSuffixList
    _PSL = PublicSuffixList(only_icann=True)
except ImportError:
    _PSL = None
    logger.warning("publicsuffixlist is not installed; registrable domains fall back "
                   "to a short suffix list and will be wrong under other suffixes.")

# Used only without the package: the common second-level ccTLD suffixes.
PUBLIC_SUFFIXES_2LD = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "co.za", "org.za", "net.za", "web.za",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "net.nz", "org.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp",
    "com.br", "net.br", "org.br",
    "co.in", "net.in", "org.in", "gov.in",
    "com.cn", "net.cn", "org.cn",
    "com.mx", "com.ar", "com.tr", "com.sg", "com.tw", "com.hk",
    "co.kr", "or.kr", "co.il", "org.il", "co.th", "com.my", "com.ph",
}


def registrable_domain(name: str) -> str:
    """
    The registrable domain for a hostname — app.dinkfoundry.com to
    dinkfoundry.com, a.b.example.co.za to example.co.za.

    Registries and domain-level products index registrable names, not
    hostnames, so querying the full name returns nothing and reads as "not
    found" rather than "wrong question". Cutting too far is the same error the
    other way: x.business.in cut to business.in asks about a public suffix.

    A name that is itself a public suffix comes back unchanged.
    """
    name = name.lower().strip(".")
    labels = name.split(".")
    if len(labels) <= 2:
        return name
    if _PSL is not None:
        return _PSL.privatesuffix(name) or name
    if ".".join(labels[-2:]) in PUBLIC_SUFFIXES_2LD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])

# --- Regex patterns for each indicator type ---
PATTERNS = {
    "ipv4": re.compile(
        r"^(\d{1,3}\.){3}\d{1,3}$"
    ),
    "domain": re.compile(
        r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    ),
    "md5": re.compile(
        r"^[a-fA-F0-9]{32}$"
    ),
    "sha1": re.compile(
        r"^[a-fA-F0-9]{40}$"
    ),
    "sha256": re.compile(
        r"^[a-fA-F0-9]{64}$"
    ),
    "email": re.compile(
        r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$"
    ),

    # Year, then a sequence of four or more digits, which is the whole CVE ID
    # syntax. Ordered ahead of username, which would otherwise claim every ID.
    "cve": re.compile(
        r"^CVE-\d{4}-\d{4,}$",
        re.IGNORECASE,
    ),

    "username": re.compile(
        r"^[a-zA-Z0-9._\-]{3,30}$"

    ),
    # Scheme-prefixed, so it cannot collide with a bare domain. Ports, paths and
    # query strings all belong to the URL rather than to the host, which is why
    # the domain pattern rejected them.
    "url": re.compile(
        r"^https?://[^\s<>\"{}|\\^`\[\]]+$",
        re.IGNORECASE,
    ),
}

# Priority order matters — more specific patterns run first. Username is last
# because it matches almost any bare token.
#
# threat_group and software were in here as regexes requiring a capital first
# letter, which is a property of how fast someone types, not of the indicator.
# Both are resolved by name lookup in detect_type now. The software regex was
# unreachable anyway — threat_group held an identical pattern and ran first.
DETECTION_ORDER = ["url", "email", "cve", "ipv4", "sha256", "sha1", "md5", "domain", "username"]


def _detected(seed: str, indicator_type: str, confidence: str) -> dict:
    return {"indicator": seed, "type": indicator_type, "confidence": confidence}


def _host_port(seed: str) -> dict | None:
    """
    Splits a host:port C2 down to its host, which is what connectors query.

    'indicator' is the host rather than the seed, so callers use it rather than
    the string they passed in. 'port' is carried for the report only.
    """
    match = HOST_PORT.match(seed)
    if not match:
        return None

    port = int(match.group("port"))
    if not 1 <= port <= 65535:
        return None

    host = match.group("host")
    for indicator_type in ("ipv4", "domain"):
        if PATTERNS[indicator_type].match(host):
            return {
                "indicator": host,
                "type": indicator_type,
                "confidence": "high",
                "port": port,
            }
    return None


def detect_type(seed: str) -> dict | None:
    """
    Accepts a seed indicator string.
    Returns a dict with 'indicator', 'type' and 'confidence', or None for no
    supported type. Case-insensitive throughout — the original spelling is
    returned untouched in 'indicator', since that is what connectors receive.
    """
    seed = seed.strip()
    if not seed:
        return None

    normalized = seed.lower()

    # Named entities beat every pattern, matched lowercase so capitalisation
    # never changes the answer.
    if normalized in KNOWN_MALWARE_FAMILIES:
        return _detected(seed, "software", "high")

    if normalized in KNOWN_THREAT_GROUPS:
        return _detected(seed, "threat_group", "high")

    if ACTOR_DESIGNATOR.match(seed):
        return _detected(seed, "threat_group", "high")

    if _is_crowdstrike_actor(seed):
        return _detected(seed, "threat_group", "high")

    # Structural types. Already case-agnostic — hex digests accept both cases and
    # hostnames are case-insensitive by definition.
    for indicator_type in DETECTION_ORDER:
        if PATTERNS[indicator_type].match(seed):
            confidence = "low" if indicator_type == "username" else "high"
            return _detected(seed, indicator_type, confidence)

    # After the loop, so a scheme-prefixed URL keeps the url type and only a
    # bare host:port reaches this.
    host_port = _host_port(seed)
    if host_port:
        return host_port

    if SUFFIXED_NAME.match(seed):
        known = actor_stem(seed) in KNOWN_THREAT_GROUPS
        return _detected(seed, "threat_group", "high" if known else "medium")

    # Whitespace rules out a username, so this is an actor name we have not seen
    # before — what the group pivot's OTX fallback exists for. This returned None
    # before, which is how a lowercase "lazarus group" ended up scored LOW.
    if _WHITESPACE.search(seed):
        return _detected(seed, "threat_group", "medium")

    return None