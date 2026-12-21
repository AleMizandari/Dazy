<script lang="ts">
  // What is done to a kind of client.
  import Choice from "./Choice.svelte";

  let { value, onchange, disabled = false }: { value: string | undefined; onchange: (value: string | undefined) => void; disabled?: boolean } = $props();
</script>

<Choice
  width={120}
  {disabled}
  options={[["allow", "Allow"], ["log", "Log"], ["challenge", "Challenge"], ["block", "Block"]]}
  value={value ?? "allow"}
  onchange={(v) => onchange(v === "allow" ? undefined : v)}
/>
