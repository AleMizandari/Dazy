#!/usr/bin/env python3
"""Splits the evaluation sets in two: `dev`, read while improving detection,
and `test`, measured once a change is done.

    python3 training/tools/split_eval.py training/data/eval/all training/data/eval

Every request of a payload lands on the same side: an attack is keyed by its
longest value, so a payload sent by GET and by POST, or in an argument and a
cookie, is not on both. Ordinary requests are keyed by site when a file holds
several, and otherwise by their longest value, so a comment and the search for
its first words stay together.
"""
import hashlib, json, os, sys, urllib.parse

# headers every request carries, which say nothing of its payload
COMMON = {"host", "user-agent", "accept", "accept-language", "accept-encoding", "content-type",
          "content-length", "connection", "upgrade-insecure-requests", "priority", "referer", "origin",
          "cache-control", "pragma", "te", "dnt"}


def strings(body):
    try:
        found, stack = [], [json.loads(body)]
    except ValueError:
        return [body]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack += item.values()
        elif isinstance(item, list):
            stack += item
        elif isinstance(item, str):
            found.append(item)
    return found or [body]


def values(request):
    url = request["url"]
    path, _, query = url.partition("?")
    found = [v for _, v in urllib.parse.parse_qsl(query, keep_blank_values=True)]
    body = request.get("data", "")
    form = urllib.parse.parse_qsl(body, keep_blank_values=True) if "=" in body and "{" not in body[:1] else []
    found += [v for _, v in form] if form else strings(body)
    found += [v for n, v in request["headers"].items() if n.lower() not in COMMON and not n.lower().startswith("sec-")]
    # filler a test tool sends next to the payload
    found = [v for v in found if len(set(v)) > 1]
    return found or [url + body]


def key(request, by_host):
    if by_host:
        return {n.lower(): v for n, v in request["headers"].items()}.get("host", "")
    longest = max(values(request), key=len)
    return " ".join(longest.lower().split())[:60]


def is_test(key):
    return hashlib.sha256(key.encode()).digest()[0] & 1 == 1


def main(source, out):
    for kind in ("attacks", "legit"):
        for at, _, files in sorted(os.walk(os.path.join(source, kind))):
            for name in sorted(f for f in files if f.endswith(".json")):
                requests = json.load(open(os.path.join(at, name)))
                hosts = {r["headers"].get("Host") or r["headers"].get("host") for r in requests}
                by_host = kind == "legit" and len(hosts) > 1
                parts = {"dev": [], "test": []}
                for request in requests:
                    parts["test" if is_test(key(request, by_host)) else "dev"].append(request)
                for part, kept in parts.items():
                    folder = os.path.join(out, part, kind, os.path.relpath(at, os.path.join(source, kind)))
                    os.makedirs(folder, exist_ok=True)
                    json.dump(kept, open(os.path.join(folder, name), "w"))
                rel = os.path.relpath(os.path.join(at, name), source)
                print(f"{rel:40} {len(parts['dev']):7} {len(parts['test']):7}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
