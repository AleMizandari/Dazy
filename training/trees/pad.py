"""Attacks padded with harmless text, to see whether added words talk a
detection down.

    python3 pad.py OUT_DIR

Every held-out attack of the recordings, of PayloadsAllTheThings and of
SecLists, and every attack of the benchmark, with each value it carries put
between sentences of Python's documentation: about 100, 400 and 1,500
characters in all, and once as they are. Nothing is fitted to these sentences.
"""

import collections
import glob
import json
import os
import random
import re
import sys
import urllib.parse

import pydoc_data.topics

random.seed(31)
SENTENCES = [s.strip() for s in re.split(r"(?<=[.!?])\s+", " ".join(pydoc_data.topics.topics.values())) if 40 <= len(s.strip()) <= 200 and not re.search(r"[<>{}$`|;'\"\\]", s)]
LENGTHS = (0, 100, 400, 1500)


def text(length):
    out = ""
    while len(out) < length:
        out += random.choice(SENTENCES) + " "
    return out.strip()


def pad(value, length):
    return f"{text(length // 2)} {value} {text(length // 2)}"


def padded(request, length):
    if length == 0:
        return request
    path, _, query = request["url"].partition("?")
    if query:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        query = urllib.parse.urlencode([(k, pad(v, length)) for k, v in pairs], quote_via=urllib.parse.quote)
    body = request.get("data") or ""
    kind = next((v for k, v in request.get("headers", {}).items() if k.lower() == "content-type"), "")
    if body and "json" in kind:
        try:
            body = json.dumps(walk(json.loads(body), length))
        except ValueError:
            body = pad(body, length)
    elif body and "=" in body:
        body = urllib.parse.urlencode([(k, pad(v, length)) for k, v in urllib.parse.parse_qsl(body, keep_blank_values=True)])
    elif body:
        body = pad(body, length)
    return {**request, "url": path + ("?" + query if query else ""), "data": body}


def walk(value, length):
    if isinstance(value, str):
        return pad(value, length)
    if isinstance(value, list):
        return [walk(v, length) for v in value]
    if isinstance(value, dict):
        return {k: walk(v, length) for k, v in value.items()}
    return value


def held_out(dump, prefix):
    """The held-out requests of each file under `prefix`, from a dump's flags."""
    rows = collections.defaultdict(list)
    for line in open(dump):
        row = json.loads(line)
        if row["src"].startswith(prefix):
            rows[row["src"]].append(row["held"])
    return rows


def main(out):
    here = os.path.dirname(os.path.abspath(__file__))
    data = os.path.join(here, "../data")
    chosen = {}
    for dump, prefix, folder in (("out/main.jsonl", "malicious/", "wcp/malicious/Malicious"), ("out/main.jsonl", "patt/", "patt"), ("out/fresh.jsonl", "seclists/", "fresh/sets/seclists")):
        for src, flags in held_out(os.path.join(here, dump), prefix).items():
            requests = json.load(open(os.path.join(data, folder, src.split("/")[1] + ".json")))
            chosen[src] = [r for r, held in zip(requests, flags) if held]
    for path in glob.glob(os.path.join(data, "bench/attacks/*.json")):
        chosen["bench/" + os.path.basename(path)[:-5]] = json.load(open(path))
    for length in LENGTHS:
        folder = os.path.join(out, str(length))
        os.makedirs(folder, exist_ok=True)
        for src, requests in chosen.items():
            name = src.replace("/", "-")
            json.dump([padded(r, length) for r in requests], open(os.path.join(folder, name + ".json"), "w"))
    print(f"{sum(len(r) for r in chosen.values())} attacks, padded to {LENGTHS}", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1])
