<script lang="ts">
  let { codes }: { codes: string[] } = $props();
  let copied = $state(false);
</script>

<p class="muted">Keep these somewhere safe. Each lets you in once if you lose your second factor; they are not shown again.</p>
<div class="codes">{#each codes as code}<span>{code}</span>{/each}</div>
<button
  class="btn"
  style="align-self: flex-start"
  onclick={async () => {
    await navigator.clipboard.writeText(codes.join("\n"));
    copied = true;
  }}>{copied ? "Copied" : "Copy codes"}</button>
