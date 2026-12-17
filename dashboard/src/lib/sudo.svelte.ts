// What needs the password and second factor again asks for them here once,
// and is tried again when they were given.

import { onSudo } from "./api";

class Sudo {
  open = $state(false);
  private waiting: { resolve: () => void; reject: (e: Error) => void }[] = [];

  ask(): Promise<void> {
    this.open = true;
    return new Promise((resolve, reject) => this.waiting.push({ resolve, reject }));
  }

  done() {
    this.open = false;
    this.waiting.splice(0).forEach((w) => w.resolve());
  }

  cancel() {
    this.open = false;
    this.waiting.splice(0).forEach((w) => w.reject(new Error("Not confirmed")));
  }
}

export const sudo = new Sudo();
onSudo(() => sudo.ask());
