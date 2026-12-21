// The API: `/api/v1`, JSON, on the dashboard's own origin. A session's
// cookie goes by itself; requests that change anything carry its CSRF token.

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }

  /// The server wants the password and second factor again first.
  get needsSudo(): boolean {
    return this.status === 403 && this.message.includes("/me/sudo");
  }
}

let csrf: string | null = null;
/// Asks for the password and second factor again; resolves once confirmed.
let confirm: (() => Promise<void>) | null = null;
/// Called when the session has ended.
let signedOut: (() => void) | null = null;

export function setCsrf(token: string | null) {
  csrf = token;
}

export function onSudo(ask: () => Promise<void>) {
  confirm = ask;
}

export function onSignedOut(then: () => void) {
  signedOut = then;
}

interface Options {
  body?: unknown;
  ifMatch?: string;
  /// Don't ask for the password again on a 403 that needs it.
  noSudo?: boolean;
  /// A 401 is an answer, not the end of the session (signing in).
  anonymous?: boolean;
}

export interface Reply<T> {
  body: T;
  etag: string | null;
}

export async function call<T = any>(method: string, path: string, options: Options = {}): Promise<Reply<T>> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (csrf && method !== "GET") headers["X-Dazy-CSRF"] = csrf;
  if (options.ifMatch) headers["If-Match"] = options.ifMatch;
  const response = await fetch(`/api/v1${path}`, {
    method,
    headers,
    credentials: "same-origin",
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  const text = await response.text();
  let body: any = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = { error: text || response.statusText };
  }
  if (!response.ok) {
    const error = new ApiError(response.status, body?.error ?? response.statusText);
    if (error.needsSudo && confirm && !options.noSudo) {
      await confirm();
      return call(method, path, { ...options, noSudo: true });
    }
    if (response.status === 401 && !options.anonymous) signedOut?.();
    throw error;
  }
  return { body: body as T, etag: response.headers.get("ETag") };
}

export const get = <T = any>(path: string) => call<T>("GET", path).then((r) => r.body);
export const post = <T = any>(path: string, body: unknown = {}, options: Options = {}) => call<T>("POST", path, { ...options, body }).then((r) => r.body);
export const put = <T = any>(path: string, body: unknown, options: Options = {}) => call<T>("PUT", path, { ...options, body }).then((r) => r.body);
export const del = <T = any>(path: string) => call<T>("DELETE", path).then((r) => r.body);

export function message(error: unknown): string {
  if (error instanceof Error) {
    const text = error.message.replace(/^error: /i, "");
    // an address or a file name is shown as it is written
    return /^\S+[:/.]\S/.test(text.split(" ")[0]) ? text : text.charAt(0).toUpperCase() + text.slice(1);
  }
  return String(error);
}
