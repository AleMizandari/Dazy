// Passkeys: the server's options as the browser wants them, and the
// browser's answer as the server reads it. Binary values travel as base64url.

const decode = (s: string): ArrayBuffer => {
  const text = atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "="));
  return Uint8Array.from(text, (c) => c.charCodeAt(0)).buffer;
};

const encode = (b: ArrayBuffer): string =>
  btoa(String.fromCharCode(...new Uint8Array(b)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

/// Passkeys belong to a host name: a page reached at an IP address cannot use them.
const byAddress = () => /^[\d.]+$|^\[.*\]$/.test(location.hostname);

export const supported = () => typeof window.PublicKeyCredential === "function" && !byAddress();

/// Makes a passkey from the server's `options` (a CreationChallengeResponse).
export async function create(options: any): Promise<any> {
  const o = options.publicKey;
  const credential = (await navigator.credentials.create({
    publicKey: {
      ...o,
      challenge: decode(o.challenge),
      user: { ...o.user, id: decode(o.user.id) },
      excludeCredentials: (o.excludeCredentials ?? []).map((c: any) => ({ ...c, id: decode(c.id) })),
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error("No passkey was made");
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    extensions: credential.getClientExtensionResults(),
    response: {
      attestationObject: encode(response.attestationObject),
      clientDataJSON: encode(response.clientDataJSON),
      transports: response.getTransports?.() ?? [],
    },
  };
}

/// Signs the server's `options` (a RequestChallengeResponse) with a passkey.
export async function sign(options: any): Promise<any> {
  const o = options.publicKey;
  const credential = (await navigator.credentials.get({
    publicKey: {
      ...o,
      challenge: decode(o.challenge),
      allowCredentials: (o.allowCredentials ?? []).map((c: any) => ({ ...c, id: decode(c.id) })),
    },
    mediation: options.mediation,
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error("The passkey did not answer");
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    extensions: credential.getClientExtensionResults(),
    response: {
      authenticatorData: encode(response.authenticatorData),
      clientDataJSON: encode(response.clientDataJSON),
      signature: encode(response.signature),
      userHandle: response.userHandle ? encode(response.userHandle) : null,
    },
  };
}
