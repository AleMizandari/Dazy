<script lang="ts">
  import type { Line } from "../lib/diff";

  let { lines }: { lines: Line[] } = $props();
</script>

<pre class="diff">{#each lines as line}<span class="line {line.kind === '+' ? 'add' : line.kind === '-' ? 'del' : ''}"><span class="sign">{line.kind}</span>{line.text}
</span>{/each}</pre>

<style>
  .diff {
    margin: 0;
    padding: 8px 0;
    overflow-x: auto;
    border-radius: 6px;
    background: var(--subtle);
    font: 12px/20px var(--mono);
  }
  .line {
    display: block;
    padding: 0 12px 0 0;
    white-space: pre;
  }
  .sign {
    display: inline-block;
    width: 28px;
    text-align: center;
    color: var(--muted);
  }
  .add {
    background: #e3f5e9;
  }
  .add .sign {
    color: var(--success);
  }
  .del {
    background: #fbe4e4;
  }
  .del .sign {
    color: var(--danger);
  }
</style>
