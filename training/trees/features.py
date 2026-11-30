import math
import re

LOCATIONS = ["url", "url_param", "referer", "referer_param", "body", "header", "cookie"]

# parameter names that usually hold free text, or that name something run or read
TEXT_NAMES = re.compile(r"(^|[._\-\[])(q|s|query|search|term|keyword|keywords|text|comment|comments|message|msg|desc|description|title|name|subject|content|body|note|notes|review|feedback|bio|about)($|[._\-\]])")
ID_NAMES = re.compile(r"(^|[._\-\[])(id|ids|uid|pid|num|page|offset|limit|count|qty|quantity|sort|order)($|[._\-\]])")
RISKY_NAMES = re.compile(r"(^|[._\-\[])(cmd|exec|command|run|file|filename|path|dir|folder|url|uri|redirect|return|next|dest|target|template|tpl|include|load|host|ip|domain|callback)($|[._\-\]])")

CHARS = ";|&`$(){}[]<>'\"=/\\.-%*#!?:,@+~^_"

SHAPES = {
    # a shell command after a separator or at the very start
    "shell_after_sep": re.compile(r"(?:[;|&`\n]|\$\(|\|\|)\s*(?:/[a-z/]*)?(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|zsh|python[0-9.]*|perl|php|ruby|ping|nslookup|echo|sleep|rm|chmod|chown|touch|cp|mv|tail|head|more|less|dir|type|powershell|cmd|net|ipconfig|ifconfig|netstat|ps|kill|env|set|export|base64|xxd|tftp|ftp|telnet|ssh|scp|nohup|crontab|systeminfo)\b"),
    "shell_at_start": re.compile(r"^\s*(?:/[a-z/]*)?(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|python[0-9.]*|perl|php|ping|nslookup|echo|sleep|rm|powershell|cmd)\s+[-/.$a-z0-9]"),
    "shell_subst": re.compile(r"\$\([^)]*\)|`[^`]+`|\$\{[a-z_]+\}"),
    "shell_ifs": re.compile(r"\$\{?ifs\}?|\$ifs"),
    "shell_redirect": re.compile(r"[0-9]?>\s*/|<\s*/|>&\s*[0-9]|/dev/(?:tcp|udp|null)"),
    "unix_paths": re.compile(r"/(?:etc|bin|usr|tmp|var|proc|dev|home|root)/"),
    "win_paths": re.compile(r"[a-z]:\\|\\windows\\|system32|win\.ini|boot\.ini"),
    "traversal": re.compile(r"\.\.[/\\]"),
    "url_scheme": re.compile(r"\b(?:https?|ftp|file|gopher|dict|ldap|php|data|jar|expect|zip|phar)://"),
    "sql_quote_logic": re.compile(r"['\"`)]\s*(?:or|and|xor|\|\||&&)\s*['\"(0-9a-z]"),
    "sql_union": re.compile(r"\bunion\b[\s(/*]+(?:all\s+)?select\b"),
    "sql_select_from": re.compile(r"\bselect\b.+\bfrom\b"),
    "sql_comment_end": re.compile(r"(?:--|#|/\*)\s*$"),
    "sql_funcs": re.compile(r"\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay|extractvalue|updatexml|load_file|char|concat|substring|ascii|version|database|user)\s*\("),
    "sql_stacked": re.compile(r";\s*(?:select|insert|update|delete|drop|create|alter|exec|declare|shutdown)\b"),
    "html_tag": re.compile(r"<\s*/?\s*[a-z][a-z0-9]*[\s/>]"),
    "html_event": re.compile(r"\bon[a-z]{3,}\s*="),
    "js_scheme": re.compile(r"(?:java|vb)script\s*:"),
    "js_call": re.compile(r"\b(?:alert|prompt|confirm|eval|settimeout|setinterval|fetch|atob|document\.|window\.|location\.)\s*[(.=]?"),
    "template": re.compile(r"\{\{.*\}\}|\$\{.*\}|<%.*%>|#\{.*\}|\{%.*%\}"),
    "jndi": re.compile(r"\$\{[^}]*(?:jndi|lower|upper|env|sys|::-)"),
    "nosql_op": re.compile(r"\$(?:ne|gt|lt|gte|lte|regex|where|in|nin|exists|or|and|expr)\b"),
    "ldap_filter": re.compile(r"\)\s*\(\s*[|&!]|\(\s*[a-z]+\s*=\s*\*|\*\)\s*\("),
    "xml_entity": re.compile(r"<!(?:doctype|entity)|\bsystem\s+['\"]"),
    "serialized": re.compile(r"\bo:[0-9]+:\"|rO0AB|aced0005|__proto__|constructor\s*\["),
    "words": re.compile(r"[a-z]{2,}"),
    "sentence": re.compile(r"[a-z]{2,}(?: [a-z]{2,}){3,}"),
}
SHAPE_NAMES = list(SHAPES)


def entropy(text):
    if not text:
        return 0.0
    counts = {}
    for c in text:
        counts[c] = counts.get(c, 0) + 1
    n = len(text)
    return -sum(k / n * math.log2(k / n) for k in counts.values())


def dense(value):
    """The dense features of a value: a list of floats, same order every time."""
    line = value["line"]
    n = max(len(line), 1)
    param = value["param"].lower()
    out = [
        float(value["score"]),
        99.0 if value["floor"] is None else float(value["floor"]),
        float(value["len"]),
        math.log1p(value["len"]),
        float(len(value["kw"])),
        float(len(value["pat"])),
    ]
    # nothing of where the value was or what it was called: in the recordings
    # every attack is in a query or body parameter of a one-letter name, so the
    # trees would learn the recording, not the attack
    letters = sum(c.isalpha() for c in line)
    digits = sum(c.isdigit() for c in line)
    spaces = line.count(" ")
    other = len(line) - letters - digits - spaces
    out += [letters / n, digits / n, spaces / n, other / n, entropy(line)]
    out += [line.count(c) / n for c in CHARS]
    out += [float(line.count(c)) for c in ";|&`$<>'\"(" ]
    # the longest run of punctuation
    run = best = 0
    for c in line:
        run = run + 1 if not (c.isalnum() or c == " ") else 0
        best = max(best, run)
    out.append(float(best))
    first = line.lstrip()[:1]
    out.append(0.0 if not first else (1.0 if first.isalnum() else 0.0))
    for name in SHAPE_NAMES:
        out.append(float(len(SHAPES[name].findall(line))))
    return out


DENSE_NAMES = (
    ["old_score", "floor", "len", "log_len", "n_kw", "n_pat"]
    + ["r_letters", "r_digits", "r_spaces", "r_other", "entropy"]
    + [f"r_{c}" for c in CHARS]
    + [f"n_{c}" for c in ";|&`$<>'\"("]
    + ["punct_run", "starts_alnum"]
    + [f"shape_{s}" for s in SHAPE_NAMES]
)
