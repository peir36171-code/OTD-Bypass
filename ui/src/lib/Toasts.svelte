<script lang="ts">
  import {
    CheckCircle2,
    Info,
    AlertTriangle,
    XCircle,
    X,
  } from "@lucide/svelte";
  import { fly } from "svelte/transition";
  import { app, dismissToast, type ToastKind } from "../store.svelte";

  const meta: Record<
    ToastKind,
    { icon: typeof Info; box: string; iconColor: string }
  > = {
    info: {
      icon: Info,
      box: "border-sky-500/30 bg-sky-950/80",
      iconColor: "text-sky-400",
    },
    success: {
      icon: CheckCircle2,
      box: "border-emerald-500/30 bg-emerald-950/80",
      iconColor: "text-emerald-400",
    },
    warning: {
      icon: AlertTriangle,
      box: "border-amber-500/30 bg-amber-950/80",
      iconColor: "text-amber-400",
    },
    error: {
      icon: XCircle,
      box: "border-red-500/30 bg-red-950/80",
      iconColor: "text-red-400",
    },
  };
</script>

<div
  class="pointer-events-none fixed top-20 right-5 z-50 flex max-h-[60vh] w-80 flex-col gap-2 overflow-y-auto"
  aria-live="polite"
  aria-label="Уведомления"
>
  {#each app.toasts as item (item.id)}
    {@const m = meta[item.kind]}
    {@const Icon = m.icon}
    <div
      transition:fly={{ y: 14, duration: 180 }}
      class="pointer-events-auto rounded-xl border p-3 shadow-2xl backdrop-blur-md {m.box}"
      role={item.kind === "error" || item.kind === "warning" ? "alert" : "status"}
    >
      <div class="flex items-start gap-2.5">
        <Icon size={17} class="{m.iconColor} mt-0.5 shrink-0" />
        <div class="min-w-0 flex-1">
          <p class="text-sm font-medium text-slate-100">{item.title}</p>
          <p class="mt-0.5 text-xs leading-relaxed text-slate-400">
            {item.body}
          </p>
        </div>
        <button
          type="button"
          class="cursor-pointer rounded p-0.5 text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-300"
          onclick={() => dismissToast(item.id)}
          aria-label="Закрыть"
        >
          <X size={14} />
        </button>
      </div>
    </div>
  {/each}
</div>
