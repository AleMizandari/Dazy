// Who is signed in, and what they may do.

import { get, post, setCsrf } from "./api";

export interface Me {
  name: string;
  role: "viewer" | "admin" | "owner";
  permissions: string[];
  csrf: string | null;
  sudo_until: number | null;
  totp: boolean;
  passkeys: { id: string; name: string; created: number }[];
  recovery_codes_left: number;
  may_give_keys: string[];
}

class Session {
  me = $state<Me | null>(null);
  /// Known once the first answer came: signed in or not.
  known = $state(false);

  async load() {
    try {
      this.me = await get<Me>("/me");
      setCsrf(this.me.csrf);
    } catch {
      this.me = null;
      setCsrf(null);
    }
    this.known = true;
  }

  signedIn(csrf: string) {
    setCsrf(csrf);
    return this.load();
  }

  async signOut() {
    try {
      await post("/logout");
    } finally {
      this.me = null;
      setCsrf(null);
    }
  }

  may(permission: string): boolean {
    return this.me?.permissions.includes(permission) ?? false;
  }
}

export const session = new Session();
