import re

CHARS = ";|&`$(){}[]<>'\"=/\\.-%*#!?:,@+~^_"

SHAPES = {
    # a shell command after a separator or at the very start
    "shell_after_sep": re.compile(r"(?:[;|&`\n]|\$\(|\|\|)\s*(?:/[a-z/]*)?(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|zsh|python[0-9.]*|perl|php|ruby|ping|nslookup|echo|sleep|rm|chmod|chown|touch|cp|mv|tail|head|more|less|dir|type|powershell|cmd|net|ipconfig|ifconfig|netstat|ps|kill|env|set|export|base64|xxd|tftp|ftp|telnet|ssh|scp|nohup|crontab|systeminfo)\b"),
    # a command with an option, a path or a variable after it, anywhere
    "shell_command": re.compile(r"\b(?:cat|wget|curl|nc|ncat|bash|sh|python[0-9.]*|perl|php|ping|nslookup|echo|sleep|rm|chmod|powershell|cmd|whoami|uname|id)\s+(?:-{1,2}[a-z]+\s+)*[-/$.~]"),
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
    "sql_comment": re.compile(r"--(?:\s|$)|/\*|\*/"),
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
}
SHAPE_NAMES = list(SHAPES)


def dense(value):
    """The dense features of a value: a list of floats, same order every time.

    Each only grows when text is added to a value, and the trees are fitted to
    only ever rise with each (`train.py`): words wrapped around an attack
    cannot talk it down. Shares of the value, its length and its entropy were
    features once, and a paragraph around an attack took the trees from
    catching 98% of attacks to 19%.
    """
    line = value["line"]
    out = [float(value["score"]), float(len(value["kw"])), float(len(value["pat"]))]
    out += [float(line.count(c)) for c in CHARS]
    # the longest run of punctuation
    run = best = 0
    for c in line:
        run = run + 1 if not (c.isalnum() or c == " ") else 0
        best = max(best, run)
    out.append(float(best))
    for name in SHAPE_NAMES:
        out.append(float(len(SHAPES[name].findall(line))))
    return out


DENSE_NAMES = (
    ["old_score", "n_kw", "n_pat"]
    + [f"n_{c}" for c in CHARS]
    + ["punct_run"]
    + [f"shape_{s}" for s in SHAPE_NAMES]
)
