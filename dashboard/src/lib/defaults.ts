// What the proxy uses where the settings say nothing: the same values as
// the `Default` impls in its Rust sources, named here beside each.

/// crates/shield/src/config.rs
export const shield = {
  requests: { per_ip: { per_sec: 50, burst: 250 }, per_network: { per_sec: 500, burst: 2500 } },
  connections: { per_ip: { per_sec: 20, burst: 60 }, max_open_per_ip: 256 },
  bans: { strikes: 5, strike_window_secs: 60, base_secs: 60, max_secs: 21600, ban_networks: true },
  attack: { multiple: 4, floor: 100, ceiling: 5000, tighten_factor: 4, challenge: true },
  heavy_hitters: { enabled: true },
  handshakes: { per_tool_fingerprint: { per_sec: 1000, burst: 5000 } },
  cache_misses: { enabled: true },
  capacity: { clients: 500000 },
};

/// crates/proxy/src/waap.rs
export const waap = {
  mode: "prevent",
  sensitivity: "medium",
  engine: "scores",
  max_body_bytes: 1048576,
  beyond_limit: "scan",
  learning: { enabled: true },
  budget: { per_second: 0 },
  time: { per_request_ms: 250 },
};

/// crates/proxy/src/config.rs, UpstreamDefaults
export const upstream = {
  connect_timeout_ms: 2000,
  read_timeout_secs: 60,
  write_timeout_secs: 60,
  connect_retries: 1,
  health_check_interval_secs: 2,
  forward_fingerprints: true,
};

/// crates/cache/src/policy.rs, SiteCache
export const cache = {
  enabled: true,
  bypass_cookies: [] as string[],
  ignore_query_params: ["utm_*", "fbclid", "gclid", "gbraid", "wbraid", "msclkid", "dclid", "yclid", "mc_cid", "mc_eid", "_ga", "_gl", "igshid", "ttclid", "twclid", "li_fat_id"],
  static_ttl_secs: 7200,
  query: "full",
  stale_while_revalidate_secs: 60,
  stale_if_error_secs: 86400,
};

/// crates/cache/src/compress.rs
export const compression = { enabled: true, gzip_level: 6, brotli_level: 4, brotli_level_cached: 8 };

/// crates/security/src/challenge.rs
export const challenge = { pass_secs: 1800, base_bits: 19, mobile_bits: 17, max_attempts: 3, lockout_secs: 300 };

/// crates/security/src/behaviour.rs
export const behaviour = { idle_secs: 1800 };

/// crates/security/src/ipintel.rs
export const ipIntel = { max_lookups_per_minute: 600 };

/// The model's kinds of attack, by the names it gives them.
export const attackTypes = [
  ["SQL Injection", "SQL injection", ""],
  ["Cross Site Scripting", "Cross-site scripting", ""],
  ["Path Traversal", "Path traversal", ""],
  ["Remote Code Execution", "Remote code execution", "Command injection too"],
  ["XML External Entity", "XML external entities", ""],
  ["LDAP Injection", "LDAP injection", ""],
  ["Vulnerability Scanning", "Vulnerability scanning", "Probing for known weak spots"],
  ["Evasion Techniques", "Evasion techniques", "Encodings that hide an attack"],
] as const;

/// crates/security/src/verified_bots.rs, CATEGORIES
export const botCategories = [
  ["search-engine", "Search engines", "Googlebot, Bingbot"],
  ["ai-crawler", "AI crawlers", "GPTBot, ClaudeBot"],
  ["ai-search", "AI search", "PerplexityBot, OAI-SearchBot"],
  ["ai-assistant", "AI assistants", "ChatGPT-User"],
  ["seo", "SEO tools", "AhrefsBot, SemrushBot"],
  ["monitoring", "Monitoring", "UptimeRobot, Pingdom"],
  ["page-preview", "Page previews", "Slackbot, Twitterbot"],
  ["archiver", "Archivers", "ia_archiver"],
  ["advertising", "Advertising", "AdsBot-Google"],
  ["feed-fetcher", "Feed readers", "Feedly"],
  ["accessibility", "Accessibility", "Accessibility checkers"],
  ["webhooks", "Webhooks", "Stripe, GitHub"],
  ["security", "Security scanners", "Qualys, Detectify"],
  ["other", "Other", "Every other named bot"],
] as const;

/// crates/proxy/src/site.rs, BEHAVIOUR
export const behaviourFindings = [
  ["scanning", "Scanning", "Most pages it asks for don’t exist"],
  ["no-resources", "No resources", "Loads pages without their styles and scripts"],
  ["ignores-cookies", "Ignores cookies", "Never sends back what it was given"],
  ["machine-timing", "Machine timing", "New pages at regular intervals"],
  ["no-navigation", "No navigation", "Never follows a link"],
  ["two-or-more", "Two or more", "Any two findings together"],
] as const;
