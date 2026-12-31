<script lang="ts">
  // The expression and action cells most rule lists show.
  import { actionBadge, folded, short } from "../lib/expression";
  import type { Rule } from "../lib/rules";

  let { rule }: { rule: Rule } = $props();
  const action = $derived(actionBadge(rule));
</script>

<td><div class="expr" title={folded(rule.expression)}>{short(rule.expression)}</div></td>
<td><span class="badge {action.badge}">{action.label}</span></td>
