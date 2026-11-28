#!/usr/bin/env python3
"""Builds attack request files from the payload lists of PayloadsAllTheThings
(github.com/swisskyrepo/PayloadsAllTheThings, MIT licence).

    git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings training/data/PayloadsAllTheThings
    python3 training/tools/fetch_payloads.py training/data/PayloadsAllTheThings training/data/patt

One file per kind of attack, in the format `waf-train` reads. Every payload is
sent twice, as the comparison project's are: first all of them as a GET
parameter, then all of them as a form body, so that the hold-out split keeps
the two requests of a payload together.
"""
import json, os, sys, urllib.parse

# folder of the repository -> name of the kind
KINDS = {
    "SQL Injection": "sqli",
    "XSS Injection": "xss",
    "Command Injection": "cmdexe",
    "Directory Traversal": "traversal",
    "File Inclusion": "inclusion",
    "Server Side Template Injection": "ssti",
    "NoSQL Injection": "nosql",
    "LDAP Injection": "ldap",
    "XXE Injection": "xxe",
    "XPATH Injection": "xpath",
    "Server Side Include Injection": "ssi",
    "CRLF Injection": "crlf",
}
PER_LIST = 3000  # a single list is not to drown the others


def main(repo, out):
    os.makedirs(out, exist_ok=True)
    payloads = {}
    for folder, kind in KINDS.items():
        for at, _, files in sorted(os.walk(os.path.join(repo, folder))):
            if "Intruder" not in os.path.basename(at):
                continue
            for name in sorted(files):
                path = os.path.join(at, name)
                if os.path.getsize(path) > 3_000_000:
                    continue
                text = open(path, encoding="utf-8", errors="replace").read()
                kept = payloads.setdefault(kind, {})
                taken = 0
                for line in text.splitlines():
                    line = line.strip()
                    # too short to be an attack by itself, or a comment of the list
                    if len(line) < 8 or len(line) > 2000 or line.startswith("#") or line in kept:
                        continue
                    kept[line] = None
                    taken += 1
                    if taken == PER_LIST:
                        break
    agent = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"}
    for kind, lines in sorted(payloads.items()):
        lines = list(lines)
        gets = [{"method": "GET", "url": "/?q=" + urllib.parse.quote(p, safe=""), "headers": agent, "data": ""} for p in lines]
        form = dict(agent, **{"Content-Type": "application/x-www-form-urlencoded"})
        posts = [{"method": "POST", "url": "/", "headers": form, "data": "q=" + urllib.parse.quote_plus(p)} for p in lines]
        with open(os.path.join(out, kind + ".json"), "w") as f:
            json.dump(gets + posts, f)
        print(f"{kind}: {len(lines)} payloads")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
