"""Fits gradient-boosted trees to the engine's scored values and compares them
with the score-table model on the same held-out part and on the benchmark.

    waf-train dump training/models/waap.data out/main.jsonl --legit .../wcp/legitimate --attacks .../wcp/malicious .../patt
    waf-train dump training/models/waap.data out/bench.jsonl --attacks .../bench/attacks .../bench/evasions --legit .../bench/legit
    .venv/bin/python train.py

The trees are fitted to the fitted part of `wcp` only, as the score table was:
`patt` and the benchmark are attacks from sources neither was fitted to. A
request is refused when a value's probability passes the line, or when the
engine made a detection without the score table (`certain`), as now.
"""

import json
import sys
import time
from collections import defaultdict

import lightgbm as lgb
import numpy as np
import scipy.sparse as sp

from features import DENSE_NAMES, dense

MEDIUM = 3  # the threat level refused at medium sensitivity
CERTAIN = 3.0  # a certain detection's score from which it is refused at medium


FOLDERS = {"legitimate": "legit", "malicious": "wcp", "patt": "patt", "docs": "docs"}


def group_of(row):
    # anything else is a fresh set: measured on, never fitted to or tuned on
    folder = row["src"].split("/")[0]
    return FOLDERS.get(folder, "fresh-" + folder)


def load(path, table, keyed):
    """Requests, with their values as indices into `table`."""
    requests = []
    for line in open(path):
        row = json.loads(line)
        ids = []
        for v in row["values"]:
            key = (v["loc"], v["param"], v["line"], v["len"], v["score"], v["floor"] if v["floor"] is not None else 99.0, tuple(v["kw"]), tuple(v["pat"]))
            index = keyed.get(key)
            if index is None:
                index = keyed[key] = len(table)
                table.append(v)
            ids.append(index)
        requests.append({"src": row["src"], "group": group_of(row), "attack": row["attack"], "held": row["held"], "threat": row["threat"], "certain": row["certain"], "ids": ids})
    return requests


def matrix(table, vocab):
    dense_rows = np.array([dense(v) for v in table], dtype=np.float32)
    rows, cols = [], []
    for i, v in enumerate(table):
        for name in set(v["kw"]) | {"pat:" + p for p in v["pat"]}:
            j = vocab.get(name)
            if j is not None:
                rows.append(i)
                cols.append(j)
    sparse = sp.csr_matrix((np.ones(len(rows), dtype=np.float32), (rows, cols)), shape=(len(table), len(vocab)))
    return sp.hstack([sp.csr_matrix(dense_rows), sparse]).tocsr()


def refused(requests, prob, line):
    """Per request: refused by the trees at this line."""
    out = np.zeros(len(requests), dtype=bool)
    for i, r in enumerate(requests):
        out[i] = r["certain"] >= CERTAIN or any(prob[j] >= line for j in r["ids"])
    return out


def share(mask, pick):
    n = int(pick.sum())
    return f"{int((mask & pick).sum()):>7} / {n:<7} {100 * (mask & pick).sum() / max(n, 1):6.2f}%"


def main():
    table, keyed = [], {}
    t = time.time()
    main_requests = load("out/main.jsonl", table, keyed) + load("out/docs.jsonl", table, keyed)
    fresh_requests = load("out/fresh.jsonl", table, keyed)
    bench_requests = load("out/bench.jsonl", table, keyed)
    print(f"loaded {len(main_requests)} + {len(bench_requests)} requests, {len(table)} distinct values ({time.time() - t:.0f}s)", flush=True)

    # validation: a fifth of the fitted part's ordinary sites and attack files'
    # payloads, for stopping and for choosing the line; never the held-out part
    # --no-docs: the doc requests are measured on but not fitted to
    fitted = {"legit", "wcp"} if "--no-docs" in sys.argv else {"legit", "wcp", "docs"}
    fit_requests = [r for r in main_requests if not r["held"] and r["group"] in fitted]
    seed = next((int(a.split("=")[1]) for a in sys.argv if a.startswith("--seed=")), 7)
    rng = np.random.default_rng(seed)
    sites = sorted({r["src"] for r in fit_requests if not r["attack"]})
    valid_sites = set(rng.choice(sites, size=len(sites) // 5, replace=False))
    for r in fit_requests:
        r["valid"] = (r["src"] in valid_sites) if not r["attack"] else bool(rng.random() < 0.2)

    # what a value was seen as in the requests it is fitted to
    counts = defaultdict(lambda: [0, 0, 0, 0])  # train neg, train pos, valid neg, valid pos
    for r in fit_requests:
        for j in set(r["ids"]):
            counts[j][2 * r["valid"] + r["attack"]] += 1
    vocab = {}
    seen = defaultdict(int)
    for j, c in counts.items():
        if c[0] + c[1]:
            for name in set(table[j]["kw"]) | {"pat:" + p for p in table[j]["pat"]}:
                seen[name] += 1
    for name, n in sorted(seen.items()):
        if n >= 3:
            vocab[name] = len(vocab)
    print(f"vocabulary: {len(vocab)} keywords and pattern groups", flush=True)

    t = time.time()
    X = matrix(table, vocab)
    print(f"features: {X.shape} ({time.time() - t:.0f}s)", flush=True)

    # --docs-weight=X: how much a value of the doc requests counts, against one of a site
    docs_weight = next((float(a.split("=")[1]) for a in sys.argv if a.startswith("--docs-weight=")), 1.0)
    docs_ids = {j for r in fit_requests if r["group"] == "docs" for j in r["ids"]}

    def rows(part):
        index, label, weight = [], [], []
        for j, c in counts.items():
            neg, pos = c[2 * part], c[2 * part + 1]
            for y, n in ((0, neg), (1, pos)):
                if n:
                    index.append(j)
                    label.append(y)
                    weight.append(min(n, 20) * (docs_weight if y == 0 and j in docs_ids else 1.0))
        return np.array(index), np.array(label), np.array(weight, dtype=np.float64)

    ti, ty, tw = rows(0)
    vi, vy, vw = rows(1)
    # the attacks weigh as much as the ordinary values together, halved
    for y, w in ((ty, tw), (vy, vw)):
        w[y == 1] *= 0.5 * w[y == 0].sum() / w[y == 1].sum()
    print(f"fitting to {len(ti)} rows ({int(ty.sum())} attack), stopping on {len(vi)}", flush=True)

    params = dict(objective="binary", learning_rate=0.05, num_leaves=31, max_depth=8, min_data_in_leaf=20,
                  feature_fraction=0.8, bagging_fraction=0.8, bagging_freq=1, lambda_l2=1.0, verbose=-1, num_threads=12, seed=seed,
                  # more of anything never makes a value look less like an attack
                  monotone_constraints=[1] * X.shape[1], monotone_constraints_method="advanced")
    train = lgb.Dataset(X[ti], ty, weight=tw)
    valid = lgb.Dataset(X[vi], vy, weight=vw, reference=train)
    t = time.time()
    booster = lgb.train(params, train, num_boost_round=600, valid_sets=[valid],
                        callbacks=[lgb.early_stopping(40, verbose=False)])
    print(f"trees: {booster.best_iteration} ({time.time() - t:.0f}s)", flush=True)
    tag = "nodocs" if "--no-docs" in sys.argv else f"w{docs_weight}-s{seed}"
    booster.save_model(f"out/trees-{tag}.txt", num_iteration=booster.best_iteration)

    prob = booster.predict(X, num_iteration=booster.best_iteration)
    json.dump(vocab, open(f"out/vocab-{tag}.json", "w"))
    np.save(f"out/prob-{tag}.npy", prob)

    # the line: the score table's false alarm rate on the validation sites
    valid_req = [r for r in fit_requests if r["valid"]]
    # real sites only: the doc requests are chosen to be hard, and would pull the line down
    v_legit = np.array([r["group"] == "legit" for r in valid_req])
    old_rate = np.mean([r["threat"] >= MEDIUM for r in valid_req if r["group"] == "legit"])
    worst = np.array([max([prob[j] for j in r["ids"]], default=0.0) if r["certain"] < CERTAIN else 1.0 for r in valid_req])
    line = float(np.quantile(worst[v_legit], 1 - old_rate))
    line_half = float(np.quantile(worst[v_legit], 1 - old_rate / 2))
    json.dump({"same": line, "half": line_half}, open(f"out/line-{tag}.json", "w"))
    print(f"validation sites: score table refuses {100 * old_rate:.2f}% of ordinary; line for the same: {line:.4f}, for half: {line_half:.4f}\n")

    report(main_requests, bench_requests, prob, {"same false alarms": line, "half the false alarms": line_half})

    imp = booster.feature_importance("gain")
    names = DENSE_NAMES + [n for n, _ in sorted(vocab.items(), key=lambda x: x[1])]
    print("\nmost useful features:")
    for k in np.argsort(-imp)[:25]:
        print(f"  {imp[k]:12.0f}  {names[k]}")


def report(main_requests, bench_requests, prob, lines):
    held = [r for r in main_requests if r["held"]]
    old = np.array([r["threat"] >= MEDIUM for r in held])
    groups = np.array([r["group"] for r in held])
    new = {name: refused(held, prob, line) for name, line in lines.items()}
    print("HELD OUT (never fitted to), medium sensitivity")
    print(f"{'':34} {'score table':>26}" + "".join(f"  {'trees, ' + n:>26}" for n in new))
    for g, label in (("wcp", "attacks caught, wcp"), ("patt", "attacks caught, patt (unseen)"), ("legit", "ordinary refused (false alarm)"), ("docs", "docs: paths, commands refused")):
        pick = groups == g
        print(f"{label:34} {share(old, pick):>26}" + "".join(f"  {share(m, pick):>26}" for m in new.values()))

    old_b = np.array([r["threat"] >= MEDIUM for r in bench_requests])
    kinds = np.array([r["src"].split("/")[0] for r in bench_requests])
    new_b = {name: refused(bench_requests, prob, line) for name, line in lines.items()}
    print("\nBENCHMARK (written by hand, never fitted to)")
    for kind, label in (("attacks", "attacks caught"), ("evasions", "evasions caught"), ("legit", "hard ordinary refused")):
        pick = kinds == kind
        print(f"{label:34} {share(old_b, pick):>26}" + "".join(f"  {share(m, pick):>26}" for m in new_b.values()))
    print("\nper benchmark file (score table -> trees at the same false alarms):")
    first = list(new_b.values())[0]
    for src in sorted({r["src"] for r in bench_requests}):
        pick = np.array([r["src"] == src for r in bench_requests])
        a, b = int((old_b & pick).sum()), int((first & pick).sum())
        if a != b:
            print(f"  {src:40} {a:>4} -> {b:<4} of {int(pick.sum())}")


if __name__ == "__main__":
    sys.exit(main())
