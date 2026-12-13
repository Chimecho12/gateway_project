import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, expect, it } from "vitest";

const read = (file: string) => readFileSync(resolve(import.meta.dirname, "../../lab/services/sdpn_ui", file), "utf8");
const decision = {
  request: "VM-01", action: "PASS", route: "ext-ai",
  integrity: {
    channel: "ohttp", certificate: { result: "pass" }, transport: { result: "pass" },
    precheck: { result: "pass" }, evidence: { result: "pass", steps_passed: 6, steps_total: 6 },
  },
};
const snapshot = {
  last_seq: 3, decisions: [decision],
  integrity: { counts: { checked: 1, evidence_ok: 1 }, dp: { sampled: 1, exported: 0 } },
  dp_audit: { available: true, enabled: true, rate: 0.05, daily_cap: 10 },
};

// 각 실행의 이벤트 핸들러는 빈 jsdom 프레임 안에 두고, 초기 조회와 SSE 모두 메모리에서 공급한다.
async function dashboard(query = "&workbench=1", initial: object = snapshot) {
  const frame = document.body.appendChild(document.createElement("iframe"));
  const doc = frame.contentDocument!;
  const win = frame.contentWindow!;
  doc.body.replaceWith(new DOMParser().parseFromString(read("index.html"), "text/html").body);
  doc.head.appendChild(doc.createElement("style")).textContent = read("style.css");
  const stream = new EventTarget();
  class LocalStream {
    addEventListener = stream.addEventListener.bind(stream);
  }
  const fetch = async (url: string) => ({ ok: url.startsWith("api/snapshot?"), json: async () => initial });
  const run = new Function("window", "document", "location", "fetch", "EventSource", "setInterval", read("app.js"));
  run(win, doc, { search: "?embedded=1" + query, hash: "#live" }, fetch, LocalStream, () => 0);
  await new Promise<void>((done) => setTimeout(done, 0));
  const get = (selector: string) => doc.querySelector<HTMLElement>(selector)!;
  const visible = (el: Element) => win.getComputedStyle(el).display !== "none";
  const panes = () => Array.from(doc.querySelectorAll(".dock-pane")).filter(visible).map((el) => el.id);
  const push = (data: object) => stream.dispatchEvent(new MessageEvent("snapshot", { data: JSON.stringify(data) }));
  return { get, visible, panes, push };
}

afterEach(() => document.body.replaceChildren());

it("VM 분할 시연은 무결성과 감사, NetFlow, OIDC, 산정 근거를 전환하며 선택 요청과 최신 요청을 구분한다", async () => {
  const { get, visible, panes, push } = await dashboard();
  expect(visible(get(".wb-request"))).toBe(true);
  expect(panes()).toEqual(["dockIntegrity"]);
  for (const [dock, pane] of Object.entries({ netflow: "dockNetflow", gov: "dockGov", calc: "dockCalc", chart: "dockChart", trace: "dockTrace", integrity: "dockIntegrity" })) {
    const button = get(`#dockTabs [data-dock=${dock}]`);
    expect(visible(button)).toBe(true);
    button.click();
    expect(panes()).toEqual([pane]);
    expect(button.getAttribute("aria-pressed")).toBe("true");
  }
  expect(get("#intReqTag").textContent).toBe("VM-01");
  expect(get("#intSteps").querySelectorAll(".s-ok")).toHaveLength(6);
  expect(get("#dpState").textContent).toBe("켜짐");
  expect(get("#dpSampled").textContent).toBe("1건 · 0건");
  expect(visible(get("#dpAuditLink"))).toBe(true);
  const rows = [decision, { request: "VM-02", action: "BLOCK", integrity: null }];
  push({ ...snapshot, last_seq: 4, decisions: rows });
  expect(get("#checkSummary").textContent).toBe("AI로 전송하지 않아 검사할 응답이 없습니다.");
  const picker = get("#wbRequest") as HTMLSelectElement;
  const select = (value: string) => {
    picker.value = value;
    picker.dispatchEvent(new Event("change"));
  };
  select("VM-01");
  push({ ...snapshot, last_seq: 5, decisions: [...rows, { ...decision, request: "VM-03" }] });
  expect(get("#intReqTag").textContent).toBe("VM-01");
  expect(get("#requestBadge").textContent).toContain("VM-01");
  expect(get("#intSteps").childElementCount).toBe(6);
  select("");
  expect(get("#intReqTag").textContent).toBe("VM-03");
  expect(panes()).toEqual(["dockIntegrity"]);
  push({ ...snapshot, last_seq: 0, decisions: [] });
  expect(get("#intSteps").childElementCount).toBe(0);
  expect(get("#intReqTag").textContent).toBe("—");
  expect(get("#requestBadge").textContent).toBe("요청 대기");
  expect(picker.disabled).toBe(true);
  expect(picker.options).toHaveLength(1);
});

it("구버전 스냅샷은 무결성과 감사 필드 미지원을 알린다", async () => {
  const { get, visible } = await dashboard("&workbench=1", { decisions: [{ request: "old", action: "PASS" }] });
  expect(get("#checkSummary").textContent).toContain("무결성 관측 정보가 없습니다");
  expect(get("#dpState").textContent).toContain("감사 정보 없음");
  expect(get("#dpSampled").textContent).toBe("—");
  expect(visible(get("#dpAuditLink"))).toBe(false);
});

it("테스트 모드에서는 모의 결과를 구별하고 감사자 링크를 숨긴다", async () => {
  const { get, visible } = await dashboard("&workbench=1&testmode=1", {
    ...snapshot, test_mode: true, dp_audit: { ...snapshot.dp_audit, simulated: true },
    decisions: [{ ...decision, integrity: { ...decision.integrity, simulated: true } }],
  });
  expect(get("#intReqTag").textContent).toContain("모의");
  expect(get("#dpState").textContent).toContain("모의");
  expect(visible(get("#dpAuditLink"))).toBe(false);
});

it("일반 관제는 요청 추적을 먼저 열고 기존 탭으로 전환한다", async () => {
  const { get, visible, panes } = await dashboard("");
  expect(visible(get("#calcToggle"))).toBe(false);
  expect(panes()).toEqual(["dockTrace"]);
  get("#dockTabs [data-dock=integrity]").click();
  expect(visible(get(".wb-request"))).toBe(true);
  expect(get("#wbRequest").textContent).toContain("VM-01");
  expect(panes()).toEqual(["dockIntegrity"]);
});
