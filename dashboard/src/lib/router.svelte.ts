// Pages by path, with the history API: links are plain <a href>, and a click
// on one stays in the page.

export const route = $state({ path: location.pathname, hash: location.hash.slice(1) });

export function navigate(to: string, replace = false) {
  const url = new URL(to, location.href);
  if (replace) history.replaceState(null, "", url);
  else history.pushState(null, "", url);
  route.path = url.pathname;
  route.hash = url.hash.slice(1);
  window.scrollTo(0, 0);
}

addEventListener("popstate", () => {
  route.path = location.pathname;
  route.hash = location.hash.slice(1);
});

addEventListener("click", (event) => {
  if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  const link = (event.target as Element).closest?.("a");
  if (!link || link.target || link.hasAttribute("download") || link.origin !== location.origin) return;
  event.preventDefault();
  navigate(link.pathname + link.search + link.hash);
});

/// The parts of `path` named by `:name` in `pattern`, or null if it does not match.
export function match(pattern: string, path: string): Record<string, string> | null {
  const want = pattern.split("/").filter(Boolean);
  const have = path.split("/").filter(Boolean);
  if (want.length !== have.length) return null;
  const params: Record<string, string> = {};
  for (let i = 0; i < want.length; i++) {
    if (want[i].startsWith(":")) params[want[i].slice(1)] = decodeURIComponent(have[i]);
    else if (want[i] !== have[i]) return null;
  }
  return params;
}
