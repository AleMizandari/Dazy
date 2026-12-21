// Which lines of `before` and `after` were taken out, put in or kept, with a
// few kept lines of context around each change.

export interface Line {
  kind: " " | "+" | "-";
  text: string;
}

export function lineDiff(before: string, after: string, context = 3): Line[] {
  const a = before.split("\n");
  const b = after.split("\n");
  // the longest common subsequence, by dynamic programming over the lines
  const n = a.length;
  const m = b.length;
  const lcs = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) lcs[i][j] = a[i] === b[j] ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
  const all: Line[] = [];
  let i = 0;
  let j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && a[i] === b[j]) all.push({ kind: " ", text: a[i++] }), j++;
    else if (j < m && (i >= n || lcs[i][j + 1] >= lcs[i + 1][j])) all.push({ kind: "+", text: b[j++] });
    else all.push({ kind: "-", text: a[i++] });
  }
  const near = all.map((_, k) => all.slice(Math.max(0, k - context), k + context + 1).some((l) => l.kind !== " "));
  return all.filter((_, k) => near[k]);
}
