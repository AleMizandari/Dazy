<script lang="ts">
  // Setting up an authenticator app: its QR code, the secret for typing in,
  // and the first code it shows.
  import qrcode from "qrcode-generator";
  import CodeBoxes from "./CodeBoxes.svelte";

  let { otpauth, secret, oncode, disabled = false }: { otpauth: string; secret: string; oncode: (code: string) => void; disabled?: boolean } = $props();
  let boxes: CodeBoxes | undefined = $state();

  const svg = $derived.by(() => {
    const qr = qrcode(0, "M");
    qr.addData(otpauth);
    qr.make();
    return qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
  });

  export function clear() {
    boxes?.clear();
  }
</script>

<div class="setup">
  <div class="qr" aria-label="QR code for the authenticator app">{@html svg}</div>
  <div class="stack grow">
    <p class="small muted">Scan it with the authenticator app, or type in the secret:</p>
    <div class="secret">{secret.replace(/(.{4})/g, "$1 ").trim()}</div>
  </div>
</div>
<div class="field">
  <span class="label">The code it shows</span>
  <CodeBoxes bind:this={boxes} {disabled} oncomplete={oncode} />
</div>

<style>
  .setup {
    display: flex;
    gap: 16px;
    align-items: center;
  }
  .qr {
    width: 132px;
    height: 132px;
    flex-shrink: 0;
  }
  .qr :global(svg) {
    width: 100%;
    height: 100%;
  }
</style>
