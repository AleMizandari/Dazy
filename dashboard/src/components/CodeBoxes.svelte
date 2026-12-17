<script lang="ts">
  // Six boxes for an authenticator's code; a pasted code fills them all.
  let { oncomplete, disabled = false }: { oncomplete: (code: string) => void; disabled?: boolean } = $props();
  let digits = $state(["", "", "", "", "", ""]);
  const boxes: HTMLInputElement[] = [];

  function put(at: number, text: string) {
    const got = text.replace(/\D/g, "").slice(0, 6 - at).split("");
    got.forEach((d, i) => (digits[at + i] = d));
    const next = Math.min(at + got.length, 5);
    boxes[next]?.focus();
    if (digits.every((d) => d)) oncomplete(digits.join(""));
  }

  export function clear() {
    digits = ["", "", "", "", "", ""];
    boxes[0]?.focus();
  }
</script>

<div class="boxes">
  {#each digits as digit, i}
    <input
      bind:this={boxes[i]}
      class="input"
      inputmode="numeric"
      autocomplete={i === 0 ? "one-time-code" : "off"}
      aria-label="Digit {i + 1}"
      maxlength={i === 0 ? 6 : 1}
      {disabled}
      value={digit}
      oninput={(e) => {
        const text = e.currentTarget.value;
        digits[i] = "";
        if (text) put(i, text);
      }}
      onkeydown={(e) => {
        if (e.key === "Backspace" && !digits[i] && i > 0) {
          digits[i - 1] = "";
          boxes[i - 1].focus();
        }
      }}
      onpaste={(e) => {
        e.preventDefault();
        put(0, e.clipboardData?.getData("text") ?? "");
      }}
    />
  {/each}
</div>

<style>
  .boxes {
    display: flex;
    gap: 8px;
  }
  .input {
    width: 44px;
    height: 44px;
    padding: 0;
    text-align: center;
    font-size: 16px;
  }
</style>
