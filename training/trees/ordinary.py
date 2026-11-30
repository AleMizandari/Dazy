import glob
import html
import json
import os
import random
import re
import subprocess
import sys
import urllib.parse

random.seed(11)
RUST = sorted(glob.glob(os.path.expanduser("~/.rustup/toolchains/stable-aarch64-apple-darwin/share/doc/rust/html")))[0]
HEADERS = {
    "Host": "docs.example",
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "*/*",
    "Accept-Language": "en-US,en;q=0.9",
}
TEXT_NAMES = ["q", "search", "query", "message", "comment", "text", "note", "body", "description", "content"]
PATH_NAMES = ["path", "file", "src", "href", "image", "url", "link", "asset", "icon", "page"]


def links(limit):
    """Relative links of the Rust documentation."""
    found = set()
    pages = glob.glob(f"{RUST}/**/*.html", recursive=True)
    random.shuffle(pages)
    for page in pages:
        text = open(page, errors="ignore").read()
        for value in re.findall(r'(?:href|src)="([^"#?:]+)"', text):
            if value.startswith(("../", "./")) or ("/" in value and not value.startswith("/")):
                found.add(html.unescape(value))
        if len(found) >= limit:
            break
    return sorted(found)


def console(limit):
    """Shell commands from the books' console examples."""
    found = set()
    for page in glob.glob(f"{RUST}/{{book,cargo,rustc,rustdoc,embedded-book,edition-guide}}/**/*.html".replace("{book,cargo,rustc,rustdoc,embedded-book,edition-guide}", "*"), recursive=True):
        text = open(page, errors="ignore").read()
        for block in re.findall(r'<code class="language-(?:console|sh|bash|shell|text)[^"]*">(.*?)</code>', text, re.S):
            for line in html.unescape(re.sub(r"<[^>]+>", "", block)).splitlines():
                line = line.strip()
                if line.startswith("$ ") and 4 < len(line) < 200:
                    found.add(line[2:])
        if len(found) >= limit:
            break
    return sorted(found)


def man(limit):
    """Lines of the man pages: examples, synopses and prose."""
    found = set()
    pages = glob.glob("/usr/share/man/man[1-8]/*")
    random.shuffle(pages)
    for page in pages:
        try:
            text = subprocess.run(["mandoc", "-T", "utf8", page], capture_output=True, timeout=5).stdout.decode("utf-8", "ignore")
        except subprocess.TimeoutExpired:
            continue
        text = re.sub(r".\x08", "", text)
        for line in text.splitlines():
            line = " ".join(line.split())
            if 8 <= len(line) <= 300 and re.search(r"[-/|;$<>.]", line):
                found.add(line)
        if len(found) >= limit:
            break
    return sorted(found)


def request(value, names):
    name = random.choice(names)
    shape = random.random()
    if shape < 0.4:
        return {"method": "GET", "url": f"/{random.choice(['search', 'find', 'docs', 'api/lookup'])}?{name}={urllib.parse.quote(value, safe='')}", "headers": HEADERS, "data": ""}
    if shape < 0.7:
        return {"method": "POST", "url": "/api/posts", "headers": {**HEADERS, "Content-Type": "application/json"}, "data": json.dumps({"title": "question", name: value})}
    return {"method": "POST", "url": "/submit", "headers": {**HEADERS, "Content-Type": "application/x-www-form-urlencoded"}, "data": f"{name}={urllib.parse.quote_plus(value)}&lang=en"}


def main(out):
    bench = set()
    for path in glob.glob(os.path.join(os.path.dirname(__file__), "../data/bench/legit/*.json")):
        for r in json.load(open(path)):
            bench.add(urllib.parse.unquote_plus(r["url"]).lower())
            bench.add(r.get("data", "").lower())
    os.makedirs(out, exist_ok=True)
    sets = {"links": (links(12000), PATH_NAMES + TEXT_NAMES), "console": (console(4000), TEXT_NAMES), "man": (man(16000), TEXT_NAMES)}
    for kind, (values, names) in sets.items():
        values = [v for v in values if not any(v.lower() in b for b in bench)]
        random.shuffle(values)
        print(f"{kind}: {len(values)} values", file=sys.stderr)
        for i in range(0, len(values), 200):
            with open(os.path.join(out, f"{kind}-{i // 200:04d}.json"), "w") as f:
                json.dump([request(v, names) for v in values[i:i + 200]], f)


if __name__ == "__main__":
    main(sys.argv[1])
