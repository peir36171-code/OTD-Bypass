import { mount } from "svelte";
import App from "./App.svelte";
import LinkTip from "./lib/LinkTip.svelte";
import "./app.css";

// Один frontend обслуживает два окна: основное и маленькую подсказку
// при наведении на ссылку. Определяем окно до монтирования компонента.
async function currentWindowLabel(): Promise<string> {
  try {
    const { getCurrentWindow } = await import("@tauri-apps/api/window");
    return getCurrentWindow().label;
  } catch {
    // Предпросмотр в браузере: Tauri API недоступен, монтируем основное окно.
    return "main";
  }
}

void (async () => {
  const component = (await currentWindowLabel()) === "link-tip" ? LinkTip : App;
  mount(component, { target: document.getElementById("app")! });
})();
