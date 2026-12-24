<script lang="ts">
  import { certificateOf } from "../lib/sites";
  import { daysLeft } from "../lib/format";

  let { site, plain = false, failed = false }: { site: any; plain?: boolean; failed?: boolean } = $props();
  const cert = $derived(certificateOf(site));
  const days = $derived(cert ? daysLeft(cert.not_after) : null);
  const text = $derived(!site?.tls ? "No HTTPS" : days === null ? (site.tls.auto ? (failed ? "Not obtained" : "Being obtained") : "Certificate on disk") : days < 0 ? "Expired" : `${days} day${days === 1 ? "" : "s"} left`);
  const tone = $derived(days === null ? (site?.tls?.auto ? (failed ? "danger" : "warning") : "") : days < 0 ? "danger" : days < 21 ? "warning" : "success");
</script>

{#if plain}<span class={days !== null && days < 21 ? (days < 0 ? "danger-text" : "") : "muted"}>{text}</span>{:else}<span class="badge {tone}">{text}</span>{/if}
