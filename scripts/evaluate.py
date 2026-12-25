# scripts/evaluate.py
# Runs the frozen labelled evaluation set and reports accuracy with intervals.

"""
Measures whether the engine is right, not whether its parts agree.

The verdict log tracks agreement between the score and the agent, and two
components can concur while both are wrong. Accuracy needs labels, which is what
tests/evaluation_set.json holds.

Report the interval, not the point estimate. A 7-of-10 run once got read as "70%
against a historical 32%" when the two intervals were [40, 89] and [20, 47] and
the rates were indistinguishable. Detecting a shift that size needs roughly 26
cases per group.

Spends VirusTotal quota, one investigation per case, so it is a deliberate run
rather than part of the test suite. Use --types or --truth to run a slice.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import argparse
import json
import time
from collections import defaultdict

from core.agent import run_agent
from core.disagreement import _wilson
from core.risk import extract_dissent, resolve_risk_level, score_level, verdict_source

EVAL_SET = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tests", "evaluation_set.json")

# HIGH and MEDIUM both count as flagged: an analyst looks at either, and reading
# MEDIUM as a miss would punish the engine for being uncertain when it is.
FLAGGED = {"HIGH", "MEDIUM"}
CLEARED = {"LOW", "UNKNOWN"}


def is_correct(resolved: str, truth: str) -> bool:
    if truth == "malicious":
        return resolved in FLAGGED
    if truth == "benign":
        return resolved in CLEARED
    return resolved == "UNKNOWN"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the labelled evaluation set.")
    parser.add_argument("--types", help="Comma-separated indicator types to include.")
    parser.add_argument("--truth", help="Comma-separated labels to include.")
    parser.add_argument("--limit", type=int, default=0, help="Stop after N cases.")
    parser.add_argument("--output", help="Write per-case results to JSON.")
    parser.add_argument("--agentic", action="store_true",
                        help="Let the planner model choose each next pivot. Compare "
                             "against a run without it before making it the default.")
    args = parser.parse_args()

    cases = json.load(open(EVAL_SET, encoding="utf-8"))["cases"]
    if args.types:
        keep = {t.strip() for t in args.types.split(",")}
        cases = [c for c in cases if c["type"] in keep]
    if args.truth:
        keep = {t.strip() for t in args.truth.split(",")}
        cases = [c for c in cases if c["truth"] in keep]
    if args.limit:
        cases = cases[:args.limit]

    print(f"{len(cases)} case(s). One investigation each, so this spends quota.")
    print(f"Pivots chosen by: {'the planner model' if args.agentic else 'the rule'}\n")
    print(f"  {'indicator':38} {'truth':10} {'score':>7} {'final':8} {'by':9} ok")

    rows = []
    for case in cases:
        seed = case["indicator"]
        try:
            result = run_agent(seed, deep=False, agentic=args.agentic)
        except Exception as e:
            print(f"  {seed[:36]:38} {case['truth']:10} FAILED {type(e).__name__}: {str(e)[:40]}")
            rows.append({**case, "error": str(e)[:120], "correct": None})
            continue

        resolved = resolve_risk_level(result)
        row = {
            **case,
            "score": result.get("context_score"),
            "score_level": score_level(result),
            "dissent": extract_dissent(result.get("summary", "")),
            "resolved": resolved,
            "decided_by": verdict_source(result),
            "correct": is_correct(resolved, case["truth"]),
            "pivot_count": result.get("pivot_count"),
            "pivot_decisions": result.get("pivot_decisions") or [],
        }
        rows.append(row)
        print(f"  {seed[:36]:38} {case['truth']:10} {row['score']:7} {resolved:8} "
              f"{row['decided_by']:9} {'Y' if row['correct'] else 'N'}")
        time.sleep(1)

    scored_all = [r for r in rows if r.get("correct") is not None]
    # Platform hosts carry content anyone can upload or build, so a feed listing
    # there describes a user, not the operator. They are reported apart.
    platform = [r for r in scored_all if r.get("group") == "platform"]
    scored = [r for r in scored_all if r.get("group") != "platform"]
    hits = [r for r in scored if r["correct"]]

    print(f"\n  accuracy {len(hits)}/{len(scored)} = {len(hits)/len(scored):.0%} "
          f"  95% CI {_wilson(len(hits), len(scored))}" if scored else "\n  no cases scored")

    by_truth = defaultdict(lambda: {"n": 0, "hits": 0})
    for r in scored:
        by_truth[r["truth"]]["n"] += 1
        by_truth[r["truth"]]["hits"] += 1 if r["correct"] else 0
    for truth, v in sorted(by_truth.items()):
        print(f"    {truth:10} {v['hits']}/{v['n']}  CI {_wilson(v['hits'], v['n'])}")
    if platform:
        ok = sum(1 for r in platform if r["correct"])
        print(f"    {'platform':10} {ok}/{len(platform)}  CI {_wilson(ok, len(platform))}  "
              f"benign platform hosts, not in the accuracy above")

    # The score decides now, so the question is no longer what the agent added
    # but what ignoring it costs. A dissent that was right is recall given up; a
    # dissent that was wrong is the non-determinism no longer being paid for.
    # Measure this every run: dissent is the only channel left for a compromised
    # legitimate site, and if it never turns out right the channel is dead.
    dissents = [r for r in scored if r["decided_by"] == "dissent"]
    would_fix = [r for r in dissents if not r["correct"] and is_correct(r["dissent"], r["truth"])]
    would_break = [r for r in dissents if r["correct"] and not is_correct(r["dissent"], r["truth"])]
    print(f"\n  agent dissented  {len(dissents)}/{len(scored)}  "
          f"would have fixed {len(would_fix)}, would have broken {len(would_break)}")
    for r in would_fix:
        print(f"     RECALL LOST  {r['indicator'][:32]:34} scored {r['resolved']}, "
              f"dissent {r['dissent']}, truth {r['truth']}")
    for r in would_break:
        print(f"     ignored well {r['indicator'][:32]:34} scored {r['resolved']}, "
              f"dissent {r['dissent']}, truth {r['truth']}")

    if args.agentic:
        # Whether the planner actually decided, or the rule stood in for it. A
        # run where most decisions fell back measures the rule, not the model.
        decisions = [d for r in rows for d in r.get("pivot_decisions") or []]
        by_model = [d for d in decisions if d.get("decided_by") == "model"]
        stops = [d for d in by_model if d.get("action") == "stop"]
        tokens = sum(((d.get("usage") or {}).get("input_tokens") or 0)
                     + ((d.get("usage") or {}).get("output_tokens") or 0) for d in decisions)
        pivots = [r["pivot_count"] for r in rows if r.get("pivot_count") is not None]
        print(f"\n  planner decisions {len(decisions)}: {len(by_model)} by the model "
              f"({len(stops)} stops), {len(decisions) - len(by_model)} fell back to the rule; "
              f"{tokens} tokens; mean pivots {sum(pivots) / len(pivots):.2f}" if pivots else
              "\n  planner made no decisions")
        for d in decisions:
            if d.get("fallback"):
                print(f"     fallback  {d['fallback'][:90]}")

    misses = [r for r in scored_all if not r["correct"]]
    if misses:
        print("\n  misses:")
        for r in misses:
            truth = "platform" if r.get("group") == "platform" else r["truth"]
            print(f"     {r['indicator'][:34]:36} truth {truth:10} got {r['resolved']:8} {r.get('note','')[:44]}")

    if args.output:
        json.dump(rows, open(args.output, "w"), indent=1)
        print(f"\n  per-case results written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
