<script lang="ts">
  import type { Safety } from "./api";
  import { SAFETY_LABEL } from "./format";
  let { safety }: { safety: Safety } = $props();
</script>

<span class="badge {safety}">{SAFETY_LABEL[safety]}</span>
