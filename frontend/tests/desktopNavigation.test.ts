import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, expect, it, vi } from "vitest";

const read = (path: string) => readFileSync(resolve(import.meta.dirname, "../../desktop/sdpn-console/ui", path), "utf8");

// Keep the desktop bridge, timers and frame URLs local to the fixture. No desktop or network access.
async function launcher(vm: boolean) {
  const host = document.body.appendChild(document.createElement("iframe"));
  const doc = host.contentDocument!;
  const win = host.contentWindow!;
  doc.body.replaceWith(new DOMParser().parseFromString(read("index.html"), "text/html").body);
  const get = <T extends HTMLElement = HTMLButtonElement>(id: string) => doc.getElementById(id) as T;
  const panel = { setOnline: vi.fn(), setSplit: vi.fn() };
  const invoke = async (cmd: string) => {
    if (cmd === "vm_mode") return vm;
    if (cmd === "check_env") return { stack_ready: true, checks: [{ id: "termui", ok: true, label: "업무 단말" }] };
    if (cmd === "get_test_mode") return { split_start: false };
    return null;
  };
  Object.assign(win, { __TAURI__: { core: { invoke }, event: { listen() {} } }, createVmPanel: () => panel });
  const notify = vi.fn();
  for (const frame of doc.querySelectorAll("iframe")) {
    Object.defineProperty(frame, "src", { writable: true, value: "about:blank" });
    Object.defineProperty(frame, "contentWindow", { value: { postMessage: notify } });
  }
  const run = new Function("window", "document", "localStorage", "setTimeout", "setInterval", read("launcher.js"));
  run(win, doc, { getItem: () => null, setItem() {} }, () => 0, () => 0);
  await new Promise<void>((resolve) => setTimeout(resolve, 0));
  return { get, doc, notify, panel };
}

afterEach(() => { document.body.replaceChildren(); });

it("화면마다 왼쪽 메뉴 한 개만 두고 느리게 열린 관제 화면도 마지막 선택을 따른다", async () => {
  const { doc, get, notify } = await launcher(false);
  expect(doc.querySelectorAll(".mtab")).toHaveLength(8);
  expect(doc.querySelectorAll("#deskRail .mtab")).toHaveLength(8);
  const frame = get<HTMLIFrameElement>("consoleFrame");
  expect(frame.src).toContain("/sdpn/?embedded=1&shell=1#live");
  for (const [id, tab] of [["tabTerms", "terms"], ["tabGw", "gateway"], ["tabEval", "eval"], ["tabHealth", "env"], ["tabLive", "live"]] as const) {
    get(id).click();
    expect(doc.querySelectorAll("[aria-current=page]")).toHaveLength(1);
    expect(get("pageName").textContent).toBe(get(id).title);
    expect(notify).toHaveBeenLastCalledWith({ type: "n2sf-switch-tab", tab }, "http://127.0.0.1:8087");
  }
  get("tabEval").click();
  notify.mockClear();
  frame.dispatchEvent(new Event("load"));
  expect(notify).toHaveBeenCalledWith({ type: "n2sf-switch-tab", tab: "eval" }, "http://127.0.0.1:8087");
});

it("VM 분할 시연에서 메뉴를 접고 화면을 왕복해도 업무 단말을 다시 열지 않는다", async () => {
  const { doc, get, panel } = await launcher(true);
  expect(get("tabSplit").getAttribute("aria-current")).toBe("page");
  expect(doc.body.classList.contains("rail-folded")).toBe(true);
  expect(panel.setOnline).toHaveBeenCalledWith(true);
  const dash = get<HTMLIFrameElement>("splitDashFrame");
  expect(dash.src).toContain("shell=1&workbench=1#live");
  get("toggleRail").click();
  expect(get("toggleRail").getAttribute("aria-expanded")).toBe("true");
  get("tabHealth").click();
  expect(panel.setSplit).toHaveBeenLastCalledWith(false);
  get("tabSplit").click();
  expect(panel.setSplit).toHaveBeenLastCalledWith(true);
  expect(get("toggleRail").getAttribute("aria-expanded")).toBe("true");
  expect(get<HTMLIFrameElement>("termFrame").src).toBe("about:blank");
});
