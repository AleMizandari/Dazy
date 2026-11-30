import glob
import json
import os
import random
import sys
import urllib.parse

from ordinary import HEADERS, PATH_NAMES, TEXT_NAMES, request

random.seed(23)
NAMES = ["q", "id", "name", "search", "redirect", "file", "lang", "token", "user", "comment", "data", "page", "cat", "ref"]


def csic(path):
    """The raw requests of a CSIC file."""
    lines = open(path, encoding="latin-1").read().split("\n")
    out, i = [], 0
    while i < len(lines):
        line = lines[i].strip()
        if not line.split(" ")[0] in ("GET", "POST", "PUT"):
            i += 1
            continue
        method, url = line.split(" ")[:2]
        url = url.replace("http://localhost:8080", "")
        headers, i = {}, i + 1
        while i < len(lines) and lines[i].strip():
            name, _, value = lines[i].partition(":")
            headers[name.strip()] = value.strip()
            i += 1
        body = ""
        if method != "GET":
            i += 1
            while i < len(lines) and not lines[i].strip():
                i += 1
            if i < len(lines) and lines[i].split(" ")[0] not in ("GET", "POST", "PUT"):
                body = lines[i].strip()
        out.append({"method": method, "url": url, "headers": headers, "data": body})
    unique = {json.dumps(r, sort_keys=True): r for r in out}
    return list(unique.values())


def readmes(seen, limit):
    found = set()
    for path in glob.glob(os.path.expanduser("~/.cargo/registry/src/*/*/README.md")):
        for line in open(path, errors="ignore"):
            line = " ".join(line.split())
            if 8 <= len(line) <= 300 and any(c in line for c in "-/|;$<>.(){}'\"") and line.lower() not in seen:
                found.add(line)
    found = sorted(found)
    random.shuffle(found)
    return found[:limit]


def place(payload, where):
    name = random.choice(NAMES)
    if where == "query":
        return {"method": "GET", "url": f"/app/view?{name}={urllib.parse.quote(payload, safe='')}&lang=en", "headers": HEADERS, "data": ""}
    if where == "form":
        return {"method": "POST", "url": "/app/save", "headers": {**HEADERS, "Content-Type": "application/x-www-form-urlencoded"}, "data": f"lang=en&{name}={urllib.parse.quote_plus(payload)}"}
    if where == "json":
        return {"method": "POST", "url": "/api/v1/items", "headers": {**HEADERS, "Content-Type": "application/json"}, "data": json.dumps({"item": {"title": "x", name: payload}, "count": 1})}
    if where == "header":
        header = random.choice(["User-Agent", "Referer", "X-Forwarded-For", "X-Api-Version", "Accept-Language"])
        return {"method": "GET", "url": "/app/home", "headers": {**HEADERS, header: payload}, "data": ""}
    return {"method": "GET", "url": "/app/home", "headers": {**HEADERS, "Cookie": f"sid=8f2a91c0; {name}={urllib.parse.quote(payload, safe='')}"}, "data": ""}


def main(raw, out):
    trained = set()
    for line in open(os.path.join(os.path.dirname(__file__), "out/main.jsonl")):
        row = json.loads(line)
        if row["attack"]:
            trained.update(v["line"] for v in row["values"])
    docs = set()
    for line in open(os.path.join(os.path.dirname(__file__), "out/docs.jsonl")):
        docs.update(v["line"] for v in json.loads(line)["values"])

    for folder in ("csic", "readmes", "seclists"):
        os.makedirs(os.path.join(out, folder), exist_ok=True)
    requests = csic(os.path.join(raw, "csic-normal.txt"))
    random.shuffle(requests)
    for i in range(0, len(requests), 500):
        json.dump(requests[i:i + 500], open(os.path.join(out, "csic", f"normal-{i // 500:03d}.json"), "w"))
    print(f"csic: {len(requests)} distinct normal requests", file=sys.stderr)

    values = readmes(docs, 10000)
    for i in range(0, len(values), 500):
        json.dump([request(v, TEXT_NAMES + PATH_NAMES) for v in values[i:i + 500]], open(os.path.join(out, "readmes", f"lines-{i // 500:03d}.json"), "w"))
    print(f"readmes: {len(values)} lines", file=sys.stderr)

    placed = {}
    for path in sorted(glob.glob(os.path.join(raw, "*.txt"))):
        kind = os.path.basename(path)[:-4]
        if kind == "csic-normal":
            continue
        payloads = sorted({l.rstrip("\r\n") for l in open(path, errors="ignore") if l.strip() and not l.startswith("# ")})
        payloads = [p for p in payloads if p.lower() not in trained and urllib.parse.unquote(p).lower() not in trained]
        random.shuffle(payloads)
        payloads = payloads[:600]
        for p in payloads:
            for where in random.sample(["query", "form", "json", "header", "cookie"], 2):
                if where in ("header", "cookie") and any(c in p for c in "\r\n"):
                    continue
                placed.setdefault((kind, where), []).append(place(p, where))
        print(f"seclists {kind}: {len(payloads)} payloads not in the recordings", file=sys.stderr)
    for (kind, where), reqs in placed.items():
        json.dump(reqs, open(os.path.join(out, "seclists", f"{kind}-{where}.json"), "w"))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
