import json
import sys
from collections import defaultdict

import numpy as np

import train

MEDIUM = 3


def main(tags):
    table, keyed = [], {}
    # the order train.py loads in, so the values have the same indices
    main_r = train.load("out/main.jsonl", table, keyed) + train.load("out/docs.jsonl", table, keyed)
    fresh_r = train.load("out/fresh.jsonl", table, keyed)
    bench_r = train.load("out/bench.jsonl", table, keyed)

    sets = defaultdict(list)  # name -> requests; (attack?) from the requests
    for r in main_r:
        if r["held"]:
            sets[{"legit": "held-out real sites", "docs": "held-out doc requests", "wcp": "held-out wcp attacks", "patt": "held-out patt attacks"}[r["group"]]].append(r)
    for r in bench_r:
        sets[{"attacks": "bench attacks", "evasions": "bench evasions", "legit": "bench hard ordinary"}[r["src"].split("/")[0]]].append(r)
    for r in fresh_r:
        folder, name = r["src"].split("/")
        if folder == "seclists":
            sets["FRESH seclists attacks"].append(r)
            kind, where = name.rsplit("-", 1)
            sets[f"  seclists in {where}"].append(r)
            sets[f"  seclists {kind.rstrip('2')}"].append(r)
        else:
            sets[f"FRESH {folder}"].append(r)

    probs = {tag: (np.load(f"out/prob-{tag}.npy"), json.load(open(f"out/line-{tag}.json"))["half"]) for tag in tags}
    print(f"{'':32} {'n':>7} {'score table':>12} | {'trees, rule line (min..max)':>30} | {'trees, line 0.03 (min..max)':>30}")
    order = sorted(sets, key=lambda s: (not s.startswith("held"), not s.startswith("bench"), s.startswith("  "), s))
    for name in order:
        rs = sets[name]
        attack = rs[0]["attack"]
        old = np.mean([r["threat"] >= MEDIUM for r in rs]) * 100
        rule = [np.mean(train.refused(rs, prob, line)) * 100 for prob, line in probs.values()]
        fixed = [np.mean(train.refused(rs, prob, 0.03)) * 100 for prob, _ in probs.values()]
        what = "caught" if attack else "refused"
        cell = lambda xs: f"{np.mean(xs):7.2f}% ({min(xs):.2f}..{max(xs):.2f})"
        print(f"{name + ' ' + what:32} {len(rs):>7} {old:11.2f}% | {cell(rule):>30} | {cell(fixed):>30}")


if __name__ == "__main__":
    main(sys.argv[1:])
