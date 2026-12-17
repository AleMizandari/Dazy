<script lang="ts">
  import { certificateOf } from "../lib/sites";
  import { daysLeft } from "../lib/format";

  let { site, plain = false }: { site: any; plain?: boolean } = $props();
  const cert = $derived(certificateOf(site));
  const days = $derived(cert ? daysLeft(cert.not_after) : null);
  const text = $derived(!site?.tls ? "No HTTPS" : days === null ? "Certificate on disk" : days < 0 ? "Expired" : `${days} day${days === 1 ? "" : "s"} left`);
  const tone = $derived(days === null ? "" : days < 0 ? "danger" : days < 21 ? "warning" : "success");
</script>

{#if plain}<span class={days !== null && days < 21 ? (days < 0 ? "danger-text" : "") : "muted"}>{text}</span>{:else}<span class="badge {tone}">{text}</span>{/if}
