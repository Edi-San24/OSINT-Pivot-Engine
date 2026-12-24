# core/scorer.py
# Loads trained models and scores indicators at runtime.
# Returns a confidence score for each pivot result, and for a domain whether its
# features are unlike the model's training data.


import os
import re
import joblib
import numpy as np
import logging
from collections import Counter
from core import hacktivist
from core.detector import ACTOR_DESIGNATOR, KNOWN_THREAT_GROUPS, _is_crowdstrike_actor, actor_stem
from core.features import extract_features, AGE_UNKNOWN
# Single source for the level mapping. scorer used to carry its own copy of
# both the (0.7, 0.4) default and the comparison, so changing one left the
# other silently disagreeing — the front end and the scorer already diverged
# that way once, calling the same 0.55 group HIGH on one side and MEDIUM on
# the other.
from core.risk import BASE_RATES, DEFAULT_THRESHOLDS, DOMAIN_BAND_PRECISION, score_to_risk
from config import MODEL_DIR
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

logging.basicConfig(level=logging.ERROR)
logger = logging.getLogger(__name__)

# Share of training domains the familiarity model treats as unlike the rest.
# Small on purpose: the note is for the rare input the classifier has little
# basis for, and flagging a fifth of everything would make it noise.
FAMILIARITY_CONTAMINATION = 0.02
FAMILIARITY_TREES = 200


# Wording that presents a name as an actor: a group noun beside it, a phrase
# naming it as one, or an attacker's verb after it. A brand in a pulse appears
# as a lure, a product or a platform instead.
_GROUP_NOUN = (r"(?:group|apt|actors?|gang|crew|hackers|hacktivists|collective|operators|"
               r"affiliates|raas|ransomware)")
_ACTOR_BEFORE = (r"(?:\b(?:group|apt|actor|gang|crew|hackers|hacktivists|collective)|"
                 r"\bknown as|\baka|\ba\.k\.a\.|\bdubbed|\btracked as|\battributed to)"
                 r"\s+(?:the\s+)?[\"'“‘«(]*")
_ACTOR_AFTER = (r"[\"'”’»)]*(?:'s)?\s+(?:(?:hack(?:er|ing)|hacktivist|threat|ransomware|cyber|"
                r"criminal|espionage|apt)\s+)?" + _GROUP_NOUN + r"\b")
_ACTOR_VERB = (r"[\"'”’»)]*\s+(?:targets|targeting|claims|compromises|resurfaces|returns|"
               r"strikes)\b")


def actor_wording(name: str):
    """A pattern matching text that presents name as an actor."""
    term = re.escape(name.strip())
    return re.compile(rf"{_ACTOR_BEFORE}{term}(?!\w)|(?<!\w){term}(?:{_ACTOR_AFTER}|{_ACTOR_VERB})",
                      re.IGNORECASE)


# An OTX adversary value can list several names, or hold free text instead.
_ADVERSARY_SEPARATORS = re.compile(r"\s*(?:[,;/()]|\band\b)\s*", re.IGNORECASE)
_TRAILING_GROUP_NOUN = re.compile(
    r"\s+(?:hack(?:er|ing)?\s+)?(?:group|apt|team|gang|crew|ransomware|hackers|hacktivists|hack)$",
    re.IGNORECASE)


def names_as_adversary(adversary, name: str) -> bool:
    """
    Whether an OTX adversary value names this actor: the whole value, or one
    name in a list, matches it. A sentence that mentions the name, or a link,
    does not.
    """
    if not isinstance(adversary, str) or "://" in adversary or "www." in adversary.lower():
        return False
    compact = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())  # noqa: E731
    want = compact(name)
    if not want:
        return False
    parts = [adversary] + _ADVERSARY_SEPARATORS.split(adversary)
    return any(compact(part) == want or compact(_TRAILING_GROUP_NOUN.sub("", part.strip())) == want
               for part in parts if part and part.strip())


def fit_familiarity(X) -> Pipeline:
    """
    An isolation forest over the classifier's feature matrix, marking the few
    inputs least like its training data. Imputed as the classifier is, so an
    unpublished registration date is not itself unusual. core/trainer.py fits it
    here, where it imports without MLflow.
    """
    return Pipeline([
        ("impute_absent", SimpleImputer(missing_values=-1, strategy="median")),
        ("forest", IsolationForest(contamination=FAMILIARITY_CONTAMINATION,
                                   n_estimators=FAMILIARITY_TREES, random_state=42)),
    ]).fit(X)

# Full marks on each component, set to the 95th percentile of the measured
# distribution across all ATT&CK groups. Must stay above the connector's
# truncation caps, or every well-documented group scores identically.
TECHNIQUE_FULL_MARKS = 78
SOFTWARE_FULL_MARKS = 23
ALIAS_FULL_MARKS = 9

# Sample volume earning full marks on a malware family pivot. Measured across
# established families: targeted ransomware sits around 27-80 while commodity
# malware runs into the thousands. Volume therefore marks whether a family is
# established, not how dangerous it is — severity comes from the tag signal —
# so this saturates early on purpose.
SAMPLE_VOLUME_FULL_MARKS = 50

# The live domain model. v2d is trained without the VirusTotal features: those
# three columns are one number viewed three ways and score well on their own,
# so a model leaning on them cannot say anything VirusTotal has not already
# said. Excluding them is what lets the model flag a domain with no detections
# against it. It also leaves out has_wildcard_dns, which needs a live probe of
# the target's zone; that probe is off by default, and a model trained on it
# reads every unprobed zone as "no wildcard".
#
# Change this tag to swap variants; the models keep their own column lists, so
# nothing else needs touching.
DOMAIN_MODEL_TAG = "v2d"

# Order of the levels, for choosing the stronger of two readings.
LEVEL_RANK = {"UNKNOWN": -1, "LOW": 0, "MEDIUM": 1, "HIGH": 2}

# VirusTotal engines that must flag a domain before the model reads its OTX
# pulses, when no curated feed lists it. Two, so no single engine decides.
OTX_CORROBORATING_DETECTIONS = 2


def otx_corroborated(pivot_result: dict) -> bool:
    """Whether a curated feed or enough VirusTotal engines back an indicator."""
    results = pivot_result.get("results") or {}

    def block(name: str) -> dict:
        value = results.get(name)
        return value if isinstance(value, dict) else {}

    detections = block("virustotal").get("malicious_votes") or 0
    return (block("threatfox").get("found") is True
            or block("urlhaus").get("found") is True
            or (isinstance(detections, (int, float))
                and detections >= OTX_CORROBORATING_DETECTIONS))


class ConfidenceScorer:
    """
    Loads trained models and scores pivot results.
    Returns a confidence score between 0 and 1. A domain scored by the model
    also says whether its features are unlike the model's training data.

    Use score_any() as the single entry point — it routes
    to the correct scoring method based on indicator type.
    """
 
    def __init__(self, org_profile: dict | None = None):
        # Only used to score hacktivist targeting overlap. Passed in rather than
        # loaded here so core.agent stays the single place the profile is read.
        self.org_profile = org_profile

        # The only model left. Absent on a clone, since domain models are
        # gitignored, and domains then fall back to evidence scoring rather than
        # to the retired IP model.
        suffix = f"_{DOMAIN_MODEL_TAG}_domain"
        self.domain_gb = self._load_model(f"gradient_boosting{suffix}.joblib")
        if self.domain_gb is None:
            logger.info("No domain model; domains are scored from feed evidence.")
        # Loaded on its own, so losing it costs the familiarity note and never
        # the score.
        self.domain_familiarity = self._load_model(f"familiarity{suffix}.joblib")

    @staticmethod
    def _load_model(filename: str):
        """A model from MODEL_DIR, or None when it is absent or cannot be read."""
        path = os.path.join(MODEL_DIR, filename)
        try:
            return joblib.load(path)
        except FileNotFoundError:
            return None
        except Exception as e:
            logger.error(f"Could not load {filename}, continuing without it: {str(e)[:120]}")
            return None

    def _risk_fields(self, score: float, thresholds: tuple = DEFAULT_THRESHOLDS) -> dict:
        """
        risk_level plus the thresholds used to reach it.

        These are calibrated per indicator type and were being thrown away: only
        confidence_score propagated, so the front end reapplied a global 0.7/0.4
        and could disagree with the level reported here. A community-scored group
        at 0.55 was HIGH to the scorer and MEDIUM on screen. Emitted as a list
        because the value round-trips through JSON.
        """
        return {
            "risk_level": score_to_risk(score, thresholds),
            "thresholds": list(thresholds),
        }
 
    def score(self, pivot_result: dict) -> dict:
        """
        Model scoring for domains, the one indicator type with a model.

        score_any only routes here when a domain model is installed; everything
        else, including domains on a checkout without one, goes to
        score_from_evidence.
        """
        gb = self.domain_gb
        if not gb:
            return {"error": "No domain model. Train one with core/trainer.py."}

        features = extract_features(pivot_result)

        import pandas as pd
        row = pd.DataFrame([features])

        # A feature vector carrying nothing means no source answered, not that
        # the indicator looks suspicious, and the model resolves the two the
        # same way. The guard stays here rather than in a feature because
        # domain_age_known is given almost no weight by the model and cannot
        # carry the distinction alone.
        #
        # The unknown-age sentinel counts as nothing, not as a value. Reading
        # it as a value would keep this from firing on exactly the vector it
        # exists to catch.
        def carries_data(column: str) -> bool:
            value = float(features.get(column, 0) or 0)
            return bool(value) and value != AGE_UNKNOWN

        trained = list(gb.feature_names_in_)
        if not any(carries_data(column) for column in trained):
            return {
                "confidence_score": 0.0,
                "risk_level": "UNKNOWN",
                "model": f"domain_{DOMAIN_MODEL_TAG}",
                "note": "No source returned data for this indicator.",
                "features_used": features,
            }

        # No nameservers at the name itself means a dead domain, a host below its
        # zone apex, or a lookup that never answered or was never asked
        # (config.LIVE_DNS). Training holds that shape almost only on the
        # malicious side, so the model would score the shape rather than the
        # domain. It abstains and the feeds decide, as they do on a checkout
        # without a model.
        if not features.get("nameserver_count"):
            evidence = self.score_from_evidence(pivot_result)
            live = (pivot_result.get("results") or {}).get("dns") or {}
            reason = (
                "Live DNS did not run for this name, so the domain model has no "
                "nameservers to read and this rests on feed evidence. "
                if isinstance(live, dict) and live.get("skipped") else
                "The domain model does not score a name with no nameservers "
                "of its own, so this rests on feed evidence. "
            )
            evidence["note"] = reason + evidence.get("note", "")
            return {**evidence, "model": f"domain_{DOMAIN_MODEL_TAG}",
                    "model_abstained": True, "features_used": features}

        # Anyone can publish an OTX pulse, and the model reads even one as strong
        # evidence. It reads them only where a curated feed or enough VirusTotal
        # engines agree; otherwise they count as feed evidence alone.
        otx_unread = bool(features.get("otx_pulse_count")) and not otx_corroborated(pivot_result)
        if otx_unread:
            row = pd.DataFrame([{**features, "otx_pulse_count": 0}])
        otx_note = ("The model did not read its OTX pulses, since neither a curated "
                    "feed nor two VirusTotal engines back them and anyone can publish one. "
                    if otx_unread else "")

        # Columns come from each model rather than from FEATURE_COLUMNS. The two
        # drifted when FEATURE_COLUMNS grew to 14 while the IP model stayed at
        # the 7 it was fitted on, and every infrastructure score raised
        # ValueError until this started reading the model's own list.
        def matrix(model):
            return row.reindex(columns=list(model.feature_names_in_), fill_value=0).fillna(0)

        confidence_score = gb.predict_proba(matrix(gb))[0][1]
        unfamiliar = self._unfamiliar(matrix)

        # Feed evidence floors the model, because the model is structurally
        # blind to a compromised legitimate site: registered years ago, real
        # mail, stable DNS, and malicious only in what it serves. The feeds
        # answer exactly that question and the engine already queries them.
        #
        # Applied here rather than left to the agent. A feed listing is
        # deterministic evidence, and the safety net for a blind spot cannot be
        # a component that sometimes declines to answer.
        #
        # A floor rather than a blend, matching the graph and temporal layers.
        # Positive evidence only raises: a benign domain has no listing, so the
        # floor is zero and nothing moves. Measured across the evaluation set,
        # the three compromised sites floor to HIGH and every benign domain is
        # untouched.
        evidence = self.score_from_evidence(pivot_result)
        floor = evidence.get("confidence_score") or 0.0
        if floor > confidence_score:
            evidence["model_score"] = round(float(confidence_score), 4)
            evidence["note"] = (
                f"Feed evidence overrode the model, which scored "
                f"{confidence_score:.4f} on infrastructure alone. "
                + otx_note + evidence.get("note", "")
            )
            evidence["unfamiliar"] = unfamiliar
            evidence["otx_unread"] = otx_unread
            return evidence

        # The measured meaning of the band, so the score reads as the model's
        # discrimination rather than as a probability. It is not calibrated:
        # 0.67 does not mean a 67% chance of being malicious, and the base rate
        # travels with it because a precision means nothing without its prior.
        #
        # Measured for this model on this dataset, so it belongs only here.
        # Addresses and URLs are scored from evidence and carry no band.
        fields = self._risk_fields(confidence_score)
        fields["band_precision"] = DOMAIN_BAND_PRECISION.get(fields["risk_level"])
        fields["band_base_rate"] = BASE_RATES["domain"]

        result = {
            "confidence_score": round(float(confidence_score), 4),
            "unfamiliar": unfamiliar,
            "model": f"domain_{DOMAIN_MODEL_TAG}",
            **fields,
            "features_used": features,
            "otx_unread": otx_unread,
        }
        if otx_note:
            result["note"] = otx_note.strip()
        return result

    def _unfamiliar(self, matrix) -> bool | None:
        """
        Whether a domain's features are unlike the model's training data, where
        the model is wrong more often. None when nothing could check, so an
        unchecked domain never reads as a familiar one. Never changes the score.
        """
        if self.domain_familiarity is None:
            return None
        try:
            return bool(self.domain_familiarity.predict(matrix(self.domain_familiarity))[0] == -1)
        except Exception as e:
            logger.warning(f"Familiarity check failed: {str(e)[:120]}")
            return None

 
    # Relevant, deduplicated pulses earning full marks when ATT&CK has nothing.
    # Modest on purpose: a genuinely new actor may have only a handful on day
    # one, and the point is to register that it exists at all.
    COMMUNITY_PULSE_FULL_MARKS = 15

    # Pulses one author can add to that volume. Anyone can publish a pulse, so
    # more from the same account says little more.
    COMMUNITY_PULSES_PER_AUTHOR = 3

    def _counted_pulses(self, otx: dict, pulse_count: int) -> int:
        """
        Pulse volume with each author's pulses counted up to the cap. Pulses
        with no readable author count as one author together. Falls back to the
        raw count when the search kept no pulse list.
        """
        pulses = otx.get("pulses") if isinstance(otx, dict) else None
        if not isinstance(pulses, list) or not pulses:
            return pulse_count
        per_author = Counter((p.get("author") or "unknown") if isinstance(p, dict) else "unknown"
                             for p in pulses)
        return sum(min(n, self.COMMUNITY_PULSES_PER_AUTHOR) for n in per_author.values())

    def _known_actor(self, name: str, otx: dict, in_attack: bool) -> str | None:
        """
        What establishes a name as an actor before its pulses' wording is read,
        or None. Searches saved before pulses kept their adversary field are
        read from the search's adversary summary.
        """
        if in_attack:
            return "ATT&CK"
        if actor_stem(name).replace(" ", "") in KNOWN_THREAT_GROUPS:
            return "the engine's actor lists"
        if ACTOR_DESIGNATOR.match(name.strip()) or _is_crowdstrike_actor(name.strip()):
            return "a vendor's actor naming scheme"
        pulses = [p for p in otx.get("pulses") or [] if isinstance(p, dict)]
        if any("adversary" in p for p in pulses):
            tagged = [p.get("adversary") for p in pulses]
        else:
            tagged = [t.get("name") for t in otx.get("adversary_tags") or [] if isinstance(t, dict)]
            tagged += list(otx.get("adversaries") or [])
        if any(names_as_adversary(a, name) for a in tagged):
            return "an OTX adversary field"
        return None

    def _score_group_from_community(self, pivot_result: dict, results: dict,
                                    in_attack: bool = False) -> dict:
        """
        Scores a threat group that MITRE ATT&CK does not profile, from OTX pulse
        volume, distinct authors, and dark web mentions.

        Caps below the ATT&CK-backed range on purpose. Community reporting
        establishes that an actor is real and active; it does not carry the
        same evidentiary weight as a curated ATT&CK profile.

        Targeting overlap is deliberately not scored here. Measured against
        KillNet, a profile the crew names scored 0.75 and one it does not scored
        0.7025 — both HIGH, because the 0.75 cap swallows the term. It is routed
        through core.relevance instead, which is what relevance_level is for.
        """
        otx = results.get("otx_search", {})
        ahmia = results.get("ahmia", {})
        assessment = results.get("hacktivist", {}) or {}

        pulse_count = otx.get("pulse_count", 0) if isinstance(otx, dict) else 0
        authors = otx.get("distinct_authors", 0) if isinstance(otx, dict) else 0
        onion_hits = len(ahmia.get("results", []) or []) if isinstance(ahmia, dict) else 0
        is_hacktivist = bool(assessment.get("is_hacktivist"))
        otx_failed = isinstance(otx, dict) and "error" in otx

        # What the branch below can actually score from. The hacktivist branch
        # ignores onion hits, so they are not usable evidence there.
        scoreable = bool(pulse_count) or (bool(onion_hits) and not is_hacktivist)

        # A failed lookup is not an empty result, and neither is a clean bill.
        if otx_failed or not scoreable:
            reason = (
                "OTX pulse search failed, so community reporting could not be checked"
                if otx_failed else
                "No match in MITRE ATT&CK, OTX community reporting, or dark web indexes"
            )
            return {
                "confidence_score": 0.0,
                "risk_level": "UNKNOWN",
                "is_hacktivist": is_hacktivist,
                "note": (
                    f"{reason}. Either the name is wrong, the source was "
                    "unavailable, or the actor is too new to have been written "
                    "up. This is an absence of data, not a clean bill."
                ),
            }

        # A name nothing establishes as an actor counts only the pulses whose
        # wording presents it as one. A brand is named in lure, product and
        # platform pulses by many authors, which otherwise reads as a busy actor.
        name = str(pivot_result.get("indicator") or "")
        pulses = otx.get("pulses") if isinstance(otx, dict) and isinstance(otx.get("pulses"), list) else None
        actor_only = None
        if pulses and name.strip() and not self._known_actor(name, otx, in_attack):
            wording = actor_wording(name)
            actor_only = [p for p in pulses if isinstance(p, dict) and wording.search(
                f"{p.get('name') or ''} {p.get('description') or ''}")]
            if not actor_only:
                return {
                    "confidence_score": 0.0,
                    **self._risk_fields(0.0, thresholds=(0.5, 0.25)),
                    "pulse_count": pulse_count,
                    "pulses_counted": 0,
                    "distinct_authors": authors,
                    "onion_mentions": onion_hits,
                    "is_hacktivist": is_hacktivist,
                    "not_an_actor": True,
                    "note": (
                        f"Not in MITRE ATT&CK or the engine's actor lists. {pulse_count} OTX "
                        f"pulses from {authors} authors mention the name, and none names it "
                        "as an actor or as a pulse's adversary, so it reads as a brand, "
                        "product or lure rather than a group."
                    ),
                }
            otx = {**otx, "pulses": actor_only}
            # Dark web pages are read the same way: a market listing the brand
            # is not reporting on an actor.
            onion_hits = sum(1 for r in ((ahmia.get("results", []) or []) if isinstance(ahmia, dict) else [])
                             if isinstance(r, dict) and wording.search(
                                 f"{r.get('title') or ''} {r.get('snippet') or ''}"))

        # What is scored: every relevant pulse, or only those naming an actor.
        scored, scored_authors = pulse_count, authors
        if actor_only is not None:
            scored = len(actor_only)
            scored_authors = len({p.get("author") or "unknown" for p in actor_only})

        # Volume says an actor is discussed; independent authors say it is not
        # one person's post amplified.
        counted = self._counted_pulses(otx, scored)
        volume = min(counted / self.COMMUNITY_PULSE_FULL_MARKS, 1.0)
        corroboration = min(scored_authors / 5, 1.0)

        if is_hacktivist:
            # These crews coordinate on Telegram, so onion hits are structurally
            # near zero and carrying that weight would only suppress the score.
            # It goes to corroboration instead.
            score = (volume * 0.55) + (corroboration * 0.45)
            basis = self._hacktivist_note(assessment, scored, scored_authors)
        else:
            underground = min(onion_hits / 5, 1.0)
            score = (volume * 0.45) + (corroboration * 0.35) + (underground * 0.20)
            basis = (
                f"{scored} OTX pulses from {scored_authors} authors, "
                f"{onion_hits} dark web mentions."
            )
        if actor_only is not None:
            basis += (f" Counts the {scored} of {pulse_count} pulses that name it as an "
                      "actor, since nothing else establishes it as one.")
        if counted < scored:
            basis += (f" Volume counts {counted} of the pulses, at most "
                      f"{self.COMMUNITY_PULSES_PER_AUTHOR} per author.")

        score = round(min(score, 0.75), 4)

        return {
            "confidence_score": score,
            **self._risk_fields(score, thresholds=(0.5, 0.25)),
            "pulse_count": pulse_count,
            "pulses_counted": counted,
            "distinct_authors": authors,
            **({"pulses_naming_actor": scored, "authors_naming_actor": scored_authors}
               if actor_only is not None else {}),
            "onion_mentions": onion_hits,
            "is_hacktivist": is_hacktivist,
            "note": (
                f"Not in MITRE ATT&CK, scored from community reporting: {basis} "
                "Capped at 0.75 since community reporting is weaker evidence "
                "than a curated ATT&CK profile."
            ),
        }

    def _hacktivist_note(self, assessment: dict, pulse_count: int, authors: int) -> str:
        """One line on what the hacktivist read was scored from."""
        parts = [f"{pulse_count} OTX pulses from {authors} authors"]
        if assessment.get("alignments"):
            parts.append(f"assessed {', '.join(assessment['alignments'][:2])}")
        if assessment.get("activities"):
            parts.append(f"activity {', '.join(assessment['activities'][:3])}")
        parts.append("dark web weight reassigned, these crews are on Telegram")
        return "; ".join(parts) + "."

    def score_threat_group(self, pivot_result: dict) -> dict:
        """
        Scores a threat group pivot based on MITRE ATT&CK coverage.
        Bypasses ML models since infrastructure features don't apply.
        Tuned thresholds: HIGH >= 0.5, MEDIUM >= 0.3.
        """
        results = pivot_result.get("results", {})
        mitre = results.get("mitre", {})
 
        if not mitre.get("found"):
            # ATT&CK absence is not evidence of absence. Hacktivist crews and
            # newly named actors are routinely missing from it, so fall back to
            # community reporting rather than returning a flat zero that reads
            # as "harmless".
            return self._score_group_from_community(pivot_result, results)
 
        # True totals from the connector. The len() fallback is for older
        # cached results only, and undercounts.
        technique_count = mitre.get("technique_count", len(mitre.get("techniques", [])))
        software_count = mitre.get("software_count", len(mitre.get("software", [])))
        alias_count = len(mitre.get("aliases", []))

        technique_score = min(technique_count / TECHNIQUE_FULL_MARKS, 1.0)
        software_score = min(software_count / SOFTWARE_FULL_MARKS, 1.0)
        alias_score = min(alias_count / ALIAS_FULL_MARKS, 1.0)
 
        confidence_score = (
            technique_score * 0.5 +
            software_score * 0.3 +
            alias_score * 0.2
        )
 
        coverage = {
            "confidence_score": round(confidence_score, 4),
            **self._risk_fields(confidence_score, thresholds=(0.65, 0.4)),
            "technique_count": technique_count,
            "software_count": software_count,
            "alias_count": alias_count,
            "note": "Score derived from MITRE ATT&CK coverage — technique breadth, tooling, and documentation depth.",
        }

        # Coverage measures how thoroughly ATT&CK documents a group, and a crew
        # working through social engineering lists few tools. Community reporting
        # is read on its own thresholds, and the higher level of the two stands.
        community = self._score_group_from_community(pivot_result, results, in_attack=True)
        if LEVEL_RANK.get(community["risk_level"], -1) <= LEVEL_RANK[coverage["risk_level"]]:
            return {**coverage, "community_level": community["risk_level"]}
        return {
            **community,
            "technique_count": technique_count,
            "software_count": software_count,
            "alias_count": alias_count,
            "coverage_score": coverage["confidence_score"],
            "coverage_level": coverage["risk_level"],
            "note": (
                f"In MITRE ATT&CK, where coverage alone reads {coverage['risk_level']} "
                f"({coverage['confidence_score']}). Scored from community reporting, "
                f"which reads higher: {community['pulse_count']} OTX pulses from "
                f"{community['distinct_authors']} authors."
            ),
        }
 
    def score_software(self, pivot_result: dict) -> dict:
        """
        Scores a software/malware family pivot based on MalwareBazaar data.
        Uses sample count and average VT detection ratio as signals.
        """
        results = pivot_result.get("results", {})
        bazaar = results.get("malwarebazaar", {})
 
        if not bazaar.get("found"):
            return {
                "confidence_score": 0.0,
                "risk_level": "UNKNOWN",
                "note": "Malware family not found in MalwareBazaar."
            }
 
        samples = bazaar.get("samples", [])
        # True total from the connector. The len() fallback is for older cached
        # results only, and undercounts.
        sample_count = bazaar.get("sample_count", len(samples))

        sample_score = min(sample_count / SAMPLE_VOLUME_FULL_MARKS, 1.0)

        # Tag risk signal — ransomware/rat/stealer tags elevate score.
        # Measured over the samples actually returned, not the true total,
        # which would dilute the ratio toward zero.
        high_risk_tags = {"ransomware", "rat", "stealer", "backdoor", "loader", "worm", "rootkit"}
        tag_hits = 0
        for sample in samples:
            tags = {t.lower() for t in sample.get("tags", [])}
            if tags & high_risk_tags:
                tag_hits += 1
        tag_score = tag_hits / len(samples) if samples else 0.0

        confidence_score = (sample_score * 0.5) + (tag_score * 0.5)
 
        return {
            "confidence_score": round(confidence_score, 4),
            **self._risk_fields(confidence_score, thresholds=(0.65, 0.4)),
            "sample_count": sample_count,
            "note": "Score derived from MalwareBazaar sample volume and malware category tags.",
        }

    # Exploitation evidence for a CVE, combined by noisy-OR as on the evidence
    # path. CISA's catalog and its SSVC "active" are confirmation; a feed tag
    # ties the CVE to live infrastructure or to samples built on it. EPSS enters
    # as its own probability, since that is what it already is.
    CVE_EVIDENCE_CEILINGS = {"kev": 0.95, "ssvc_active": 0.90, "threatfox_tag": 0.75,
                             "urlhaus_tag": 0.60, "malwarebazaar_tag": 0.60}

    def score_cve(self, pivot_result: dict) -> dict:
        """
        Exploitation priority, which is what a CVE is triaged on.

        Severity is reported in the findings and does not raise the score: a
        critical CVE nobody exploits is a patching task rather than a threat.
        UNKNOWN when no exploitation source answered, or when no source has any
        record of the ID at all.
        """
        results = pivot_result.get("results", {})
        nvd = results.get("nvd") or {}
        kev = results.get("kev") or {}
        epss = results.get("epss") or {}
        tagged = {key: results.get(key) or {}
                  for key in ("threatfox_tag", "urlhaus_tag", "malwarebazaar_tag")}
        ssvc = (nvd.get("ssvc") or {}) if "error" not in nvd else {}

        answered = [s for s in (kev, epss, *tagged.values()) if s and "error" not in s]
        if ssvc:
            answered.append(ssvc)
        # A reserved ID can be exploited, and tagged, before NVD publishes it.
        unpublished = nvd.get("found") is False and not any(
            s.get("found") for s in (kev, epss, *tagged.values()))

        if not answered or unpublished:
            return {
                "confidence_score": 0.0,
                "risk_level": "UNKNOWN",
                "note": ("No source has a record of this CVE ID." if unpublished else
                         "No exploitation source answered, so priority cannot be judged."),
            }

        signals = []
        if kev.get("found"):
            signals.append(("CISA KEV", self.CVE_EVIDENCE_CEILINGS["kev"]))
        if str(ssvc.get("exploitation", "")).lower() == "active":
            signals.append(("CISA SSVC active", self.CVE_EVIDENCE_CEILINGS["ssvc_active"]))
        for key, block in tagged.items():
            if block.get("found"):
                signals.append((key, self.CVE_EVIDENCE_CEILINGS[key]))
        if epss.get("found") and epss.get("epss") is not None:
            signals.append(("EPSS", float(epss["epss"])))

        remaining = 1.0
        for _, value in signals:
            remaining *= 1 - value
        score = 1 - remaining

        return {
            "confidence_score": round(score, 4),
            **self._risk_fields(score),
            "note": ("Exploitation priority from CISA KEV, CISA SSVC, feed tags and EPSS. "
                     "Severity is reported but does not raise it."),
        }

    # VirusTotal detections earning full marks on an address. Deliberately low,
    # and much lower than the file threshold, because VirusTotal is slow on
    # fresh infrastructure: an address a feed rates at high confidence commonly
    # carries only a handful of detections.
    IP_DETECTION_FULL_MARKS = 6

    # URLhaus entries earning full marks. A host serving five known malware URLs
    # is a distribution point whatever else is true of it.
    IP_URL_FULL_MARKS = 5

    # Ceiling each source can reach on its own, combined by noisy-OR rather than
    # averaged.
    #
    # Averaging reproduces the absence bug: a source answering "not found"
    # scores zero and is folded into the mean, dragging a high-confidence
    # listing down. URLhaus tracks malware URLs rather than C2 addresses, so its
    # silence about a C2 is expected and says nothing about the address.
    #
    # Noisy-OR treats each source as independent evidence FOR maliciousness. A
    # source with nothing to report contributes exactly nothing instead of
    # voting innocent, and corroboration accumulates.
    #
    # ThreatFox leads because it is curated, carries its own confidence and is
    # fastest on new infrastructure. VirusTotal sits third on purpose: weighting
    # it higher rebuilds the failure the domain model was redone to escape, where
    # the score could say nothing VirusTotal had not already said.
    IP_EVIDENCE_CEILINGS = {"threatfox": 0.80, "urlhaus": 0.70, "virustotal": 0.50, "otx": 0.30}

    def score_from_evidence(self, pivot_result: dict) -> dict:
        """
        Scores an indicator from feed evidence rather than from a model.

        Used for addresses and URLs, and for domains on a checkout with no
        domain model installed. The four sources below answer for all three
        types, so one scorer covers them.

        The IP model it replaces never measured what it claimed to. Its benign
        class was built by resolving domains, so every benign row had domains
        pointing at it and mature multi-service hosting behind it, while every
        malicious row was a minimal single-purpose box from a feed. Any feature
        correlating with "established multi-service host" then separated the
        classes, which is why dns_record_count scored AUC 0.139 and
        total_open_ports 0.299 — both inverted, both artefacts of sampling.
        Matched sampling against URLhaus payload hosts did not fix it, because
        those are compromised routers rather than hosting businesses.

        Measured band precision said the same thing before the cause was known:
        every address published from this engine landed in the MEDIUM band, at
        0.95x the base rate, which is no information at all.
        """
        # Reserved, private and documentation space cannot host anything, so
        # "checked, nothing found" misdescribes it. 192.0.2.55 is RFC 5737
        # documentation space and was reporting LOW, which reads as a clean bill
        # of health for an address that is not routable at all.
        indicator = (pivot_result.get("indicator") or "").strip()
        if pivot_result.get("type") == "ipv4":
            try:
                import ipaddress
                if not ipaddress.ip_address(indicator).is_global:
                    return {
                        "confidence_score": 0.0,
                        "risk_level": "UNKNOWN",
                        "note": "Not a globally routable address (reserved, private or documentation space).",
                    }
            except ValueError:
                pass

        results = pivot_result.get("results", {})
        tf = results.get("threatfox", {}) or {}
        uh = results.get("urlhaus", {}) or {}
        vt = results.get("virustotal", {}) or {}
        otx = results.get("otx", {}) or {}

        # An error is an unanswered question. A zero from a source that did
        # answer is a finding. Conflating them is how an outage becomes a clean
        # bill of health.
        answered = {
            "threatfox": "error" not in tf and "found" in tf,
            "urlhaus": "error" not in uh and "found" in uh,
            "virustotal": "error" not in vt and "malicious_votes" in vt,
            "otx": "error" not in otx and otx.get("pulse_count") is not None,
        }

        if not any(answered.values()):
            return {
                "confidence_score": 0.0,
                "risk_level": "UNKNOWN",
                "note": "No source answered for this indicator.",
            }

        detections = vt.get("malicious_votes", 0) or 0
        pulses = otx.get("pulse_count") or 0
        # Counted by author where the lookup says how many there were, since one
        # account publishing five pulses is one opinion. Older results carry
        # only the pulse count.
        authors = otx.get("distinct_authors")
        otx_weight = authors if isinstance(authors, int) else pulses

        # URLhaus scales an address by how many malicious URLs it carries, but
        # a URL pivot asks query_url about the exact URL and that response has
        # no url_count field, so a confirmed listing would otherwise read as
        # zero. A direct listing is one reported URL and earns full marks rather
        # than a fifth of them.
        if pivot_result.get("type") == "url":
            url_count = 1 if uh.get("found") else 0
            urlhaus_signal = float(url_count)
        else:
            url_count = int(uh.get("url_count") or 0) if uh.get("found") else 0
            urlhaus_signal = min(url_count / self.IP_URL_FULL_MARKS, 1.0)

        signals = {
            "threatfox": (tf.get("max_confidence") or 0) / 100 if tf.get("found") else 0.0,
            "urlhaus": urlhaus_signal,
            "virustotal": min(detections / self.IP_DETECTION_FULL_MARKS, 1.0),
            "otx": min(otx_weight / 5, 1.0),
        }

        # Noisy-OR over the sources that answered. A source that answered with
        # nothing found contributes a factor of 1 and leaves the score untouched,
        # rather than averaging it downward.
        remaining = 1.0
        for source, ceiling in self.IP_EVIDENCE_CEILINGS.items():
            if answered[source]:
                remaining *= 1.0 - ceiling * signals[source]
        confidence_score = 1.0 - remaining

        return {
            "confidence_score": round(float(confidence_score), 4),
            **self._risk_fields(confidence_score, thresholds=(0.5, 0.25)),
            "sources_answered": sorted(k for k, v in answered.items() if v),
            "malware_families": tf.get("malware_families") or [],
            # ThreatFox's own call on whether the host was taken over rather than
            # provisioned. It changes the response, not the score: a compromised
            # host has an owner who is a victim and should be notified, not
            # blocklisted.
            "is_compromised": bool(tf.get("is_compromised")),
            "malicious_urls": url_count,
            "note": "Score derived from ThreatFox, URLhaus, VirusTotal and OTX evidence.",
        }

    # VirusTotal detections earning full marks on a file. Roughly 70 engines
    # scan a sample: established malware lands in the 55-70 range, while a one
    # or two vendor hit is more often a false positive than a find. Saturating
    # at 40 tops out a confidently detected sample without demanding unanimity.
    HASH_DETECTION_FULL_MARKS = 40

    def score_hash(self, pivot_result: dict) -> dict:
        """
        Scores a file hash from what a hash pivot actually collects: VirusTotal
        detections, MalwareBazaar corroboration, and ATT&CK coverage.

        Deliberately not routed through the infrastructure model. That model
        reads open ports, DNS records and hosting country, none of which a file
        has, so every hash landed on the same point in its feature space and
        scored identically — 0.956 for all fourteen across saved investigations.
        """
        results = pivot_result.get("results", {})
        vt = results.get("virustotal", {}) or {}
        bazaar = results.get("malwarebazaar", {}) or {}
        mitre = results.get("mitre", {}) or {}

        # An error is an unanswered question, not a verdict of zero detections.
        vt_answered = "error" not in vt and "malicious_votes" in vt
        detections = vt.get("malicious_votes", 0) if vt_answered else 0
        in_bazaar = bool(bazaar.get("found"))
        in_attack = bool(mitre.get("found"))

        # Silence from every source is not a clean bill of health. A hash nobody
        # has seen is unknown, and reporting LOW would read as "checked, fine".
        if not vt_answered and not in_bazaar and not in_attack:
            return {
                "confidence_score": 0.0,
                "risk_level": "UNKNOWN",
                "note": "No VirusTotal, MalwareBazaar or ATT&CK record for this hash.",
            }

        detection_score = min(detections / self.HASH_DETECTION_FULL_MARKS, 1.0)

        # Corroboration is scored separately because being catalogued by
        # MalwareBazaar or profiled in ATT&CK means a human classified the
        # sample, which a detection count on its own does not.
        high_risk_tags = {"ransomware", "rat", "stealer", "backdoor", "loader", "worm", "rootkit"}
        tags = {str(t).lower() for t in (bazaar.get("tags") or [])}

        corroboration = 0.0
        if in_bazaar:
            corroboration += 0.5
        if tags & high_risk_tags:
            corroboration += 0.25
        if in_attack:
            corroboration += 0.25

        confidence_score = (detection_score * 0.65) + (corroboration * 0.35)

        return {
            "confidence_score": round(confidence_score, 4),
            **self._risk_fields(confidence_score, thresholds=(0.65, 0.4)),
            "detections": detections,
            "malware_family": vt.get("malware_family") or bazaar.get("malware_family"),
            "note": "Score derived from VirusTotal detections, MalwareBazaar catalogue and ATT&CK coverage.",
        }
 
    def score_identity(self, pivot_result: dict) -> dict:
        """
        Scores email and username pivots based on SpiderFoot findings.
        Returns 0.0 when --deep was not used and SpiderFoot was skipped.
        """
        results = pivot_result.get("results", {})
        spiderfoot = results.get("spiderfoot", {})
 
        if spiderfoot.get("skipped"):
            return {
                "confidence_score": 0.0,
                "risk_level": "UNKNOWN",
                "note": "SpiderFoot skipped — re-run with --deep for identity enrichment.",
            }
 
        finding_count = spiderfoot.get("finding_count", 0)
        scan_status = spiderfoot.get("scan_status", "")
 
        if scan_status == "TIMEOUT" or finding_count == 0:
            return {
                "confidence_score": 0.0,
                "risk_level": "UNKNOWN",
                "note": "SpiderFoot scan timed out or returned no findings.",
            }
 
        # More findings = more exposed footprint = higher risk
        confidence_score = min(finding_count / 50, 1.0)
 
        return {
            "confidence_score": round(confidence_score, 4),
            **self._risk_fields(confidence_score, thresholds=(0.5, 0.3)),
            "finding_count": finding_count,
            "note": "Score derived from SpiderFoot identity footprint breadth.",
        }
 
    def score_any(self, pivot_result: dict) -> dict:
        """
        Centralized scoring router. Picks the right method based on
        indicator type so every pivot gets a meaningful score instead
        of defaulting to 0.0205 when infrastructure features are absent.
 
        Routing:
          threat_group -> score_threat_group (MITRE ATT&CK coverage)
          software     -> score_software     (MalwareBazaar sample volume)
          hash         -> score_hash         (detections, catalogue, ATT&CK)
          cve          -> score_cve          (exploitation: KEV, SSVC, feed tags, EPSS)
          ipv4/url     -> score_from_evidence (ThreatFox, URLhaus, VT, OTX)
          email/username/filename -> score_identity (SpiderFoot findings)
          domain                  -> score (ML model), or score_from_evidence
                                     when no domain model is installed

        A source answer in a shape the scorer does not expect makes the score
        UNKNOWN with the error recorded, rather than ending the investigation
        and losing every pivot already collected.
        """
        try:
            return self._route(pivot_result)
        except Exception as e:
            logger.exception(f"Scoring failed for {str(pivot_result.get('indicator', ''))[:60]}")
            return {
                "confidence_score": 0.0,
                "risk_level": "UNKNOWN",
                "error": f"scoring failed: {type(e).__name__}: {str(e)[:160]}",
                "note": "A source answered in a shape the scorer could not read, so "
                        "no score was produced. This is not a clean result.",
            }

    def _route(self, pivot_result: dict) -> dict:
        """Picks the scoring method for the indicator type. See score_any."""
        indicator_type = pivot_result.get("type", "")

        if indicator_type == "threat_group":
            return self.score_threat_group(pivot_result)
        elif indicator_type == "software":
            return self.score_software(pivot_result)
        elif indicator_type == "hash":
            return self.score_hash(pivot_result)
        elif indicator_type == "cve":
            return self.score_cve(pivot_result)
        elif indicator_type in {"email", "username", "filename"}:
            return self.score_identity(pivot_result)
        elif indicator_type == "domain" and self.domain_gb is not None:
            return self.score(pivot_result)
        # Addresses, URLs, and domains on a checkout without the domain model.
        # That last case is every fresh clone, since domain models are
        # gitignored, and it used to fall through to the IP model — which was
        # retired precisely because it had learned to tell a busy server from a
        # quiet one.
        return self.score_from_evidence(pivot_result)
 