<script lang="ts">
  import { onMount } from "svelte";
  import { Link2, X } from "@lucide/svelte";
  import type { HoverLink } from "../types";

  let url = $state("");
  let label = $state("");
  let host = $state("");
  let urlStyle = $state<"host" | "full">("host");
  let busy = $state(false);
  let error = $state<string | null>(null);
  // Ссылка, пришедшая во время команды: Rust не повторит событие, если
  // отбросить его, поэтому показываем её сразу после ответа.
  let pendingLink = $state<HoverLink | null>(null);

  // Вторая строка: домен по умолчанию, полный адрес — если так выбрано.
  let detail = $derived(
    error ??
      (urlStyle === "full"
        ? url
        : label && label !== host
          ? `${label} · ${host}`
          : host || url),
  );

  function show(link: HoverLink): void {
    // Пока команда в полёте, подсказка обязана показывать ту же ссылку.
    if (busy) {
      pendingLink = link;
      return;
    }
    error = null;
    url = link.url;
    label = link.label?.trim() || "";
    urlStyle = link.url_style === "full" ? "full" : "host";
    try {
      host = new URL(link.url).host.replace(/:\d+$/, "");
    } catch {
      host = link.url;
    }
  }

  onMount(() => {
    let stopped = false;
    let unlisten: (() => void) | undefined;

    void (async () => {
      try {
        const { listen } = await import("@tauri-apps/api/event");
        const offLink = await listen<HoverLink>("otd-hover-link", (event) => {
          show(event.payload);
        });
        const offHide = await listen("otd-hide-hover-link", () => {
          if (busy) {
            // Скрытие важнее ссылки, пришедшей до него.
            pendingLink = null;
            return;
          }
          url = "";
          label = "";
          host = "";
          urlStyle = "host";
          error = null;
        });
        if (stopped) {
          offLink();
          offHide();
          return;
        }
        unlisten = () => {
          offLink();
          offHide();
        };
      } catch (e) {
        console.error("link tip listener failed", e);
      }
    })();

    return () => {
      stopped = true;
      unlisten?.();
    };
  });

  async function act(command: "open_hover_link" | "hide_hover_link"): Promise<void> {
    if (busy || !url) return;
    busy = true;
    // Динамический import — точка вытеснения: событие скрытия или новая
    // ссылка не должны подменить адрес, который увидел пользователь.
    const targetUrl = url;
    // Ошибка именно этого вызова: прошлая не должна вернуться после успеха.
    let failure: string | null = null;
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      await invoke(command, command === "open_hover_link" ? { url: targetUrl } : undefined);
    } catch (e) {
      failure = String(e);
      error = failure;
    } finally {
      busy = false;
      // Показываем ссылку, которую курсор нашёл, пока команда выполнялась.
      const next = pendingLink;
      pendingLink = null;
      if (next) {
        show(next);
        // Ошибка команды важнее новой ссылки: не даём `show` её стереть.
        if (failure) error = failure;
      } else if (!failure) {
        // Успешный повтор без новой ссылки не должен оставлять старую ошибку.
        error = null;
      }
    }
  }
</script>

<div
  class="flex h-full w-full items-center gap-2 rounded-lg border border-sky-500/25 bg-[#111827] px-3 py-2 text-slate-200 shadow-lg"
  role="group"
  aria-label="Ссылка под курсором"
>
  <Link2 size={15} class="shrink-0 text-sky-400" />
  <div class="min-w-0 flex-1">
    <p class="truncate text-[11px] font-medium text-slate-200">
      {label || "Ссылка под курсором"}
    </p>
    <p
      class="truncate font-mono text-[10px]"
      class:text-rose-300={error !== null}
      class:text-slate-400={error === null}
      role="status"
      aria-live="polite"
      title={url}
    >
      {detail}
    </p>
  </div>
  <button
    type="button"
    class="shrink-0 cursor-pointer rounded-md bg-sky-500/20 px-2 py-1 text-[10px] font-medium text-sky-100 transition-colors hover:bg-sky-500/35 disabled:opacity-50"
    onclick={() => void act("open_hover_link")}
    disabled={busy || !url}
  >
    Открыть через обход
  </button>
  <button
    type="button"
    class="shrink-0 cursor-pointer rounded-md p-1 text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-200 disabled:opacity-50"
    title="Скрыть"
    aria-label="Скрыть подсказку"
    onclick={() => void act("hide_hover_link")}
    disabled={busy}
  >
    <X size={12} />
  </button>
</div>
