import json
import sys

import lightgbm as lgb

from features import DENSE_NAMES


def main(tags, out, line=0.05):
    tags = tags.split(",")
    # one vocabulary for all: each fit's own indices are mapped onto it
    vocabs = [json.load(open(f"out/vocab-{tag}.json")) for tag in tags]
    vocab = {name: i for i, name in enumerate(sorted(set().union(*vocabs)))}
    dense = len(DENSE_NAMES)
    trees = []
    for tag, own in zip(tags, vocabs):
        model = lgb.Booster(model_file=f"out/trees-{tag}.txt").dump_model()
        assert model["objective"].startswith("binary sigmoid:1"), model["objective"]
        names = {i: name for name, i in own.items()}
        mapped = lambda f: f if f < dense else dense + vocab[names[f - dense]]
        for info in model["tree_info"]:
            tree = {"feature": [], "threshold": [], "left": [], "right": [], "leaf": [0.0] * info["num_leaves"]}

            def child(node):
                if "leaf_value" in node:
                    tree["leaf"][node.get("leaf_index", 0)] = node["leaf_value"] / len(tags)
                    return -(node.get("leaf_index", 0) + 1)
                assert node["decision_type"] == "<=" and node["missing_type"] == "None", node
                index = node["split_index"]
                while len(tree["feature"]) <= index:
                    for key in ("feature", "threshold", "left", "right"):
                        tree[key].append(0)
                tree["feature"][index] = mapped(node["split_feature"])
                tree["threshold"][index] = node["threshold"]
                tree["left"][index] = child(node["left_child"])
                tree["right"][index] = child(node["right_child"])
                return index

            assert child(info["tree_structure"]) in (0, -1)
            trees.append(tree)
    version = f"trees-{tags[0]}" if len(tags) == 1 else f"trees-{len(tags)}x-{tags[0]}..{tags[-1]}"
    json.dump({"version": version, "line": line, "dense": DENSE_NAMES, "vocab": vocab, "trees": trees}, open(out, "w"), separators=(",", ":"))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], *(float(a) for a in sys.argv[3:]))
