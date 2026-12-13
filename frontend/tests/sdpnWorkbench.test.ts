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

it("VM 분할 시연에서 요청별 무결성·감사와 추적을 열고 NetFlow·OIDC로 돌아온다", async () => {
  const { get, visible, panes, push } = await dashboard();
  expect(visible(get(".wb-tabs"))).toBe(true);
  expect(panes()).toEqual(["dockNetflow", "dockGov"]);
  get(".wb-tabs [data-dock=integrity]").click();
  expect(panes()).toEqual(["dockIntegrity"]);
  expect(get("#intReqTag").textContent).toBe("VM-01");
  expect(get("#intSteps").querySelectorAll(".s-ok")).toHaveLength(6);
  expect(get("#dpState").textContent).toBe("켜짐");
  expect(get("#dpSampled").textContent).toBe("1 · 0");
  expect(visible(get("#dpAuditLink"))).toBe(true);
  push({ ...snapshot, last_seq: 4, decisions: [decision, { request: "VM-02", action: "BLOCK", integrity: null }] });
  expect(get("#intLayers").textContent).toContain("보내지 않은 요청");
  get(".wb-tabs [data-dock=trace]").click();
  expect(panes()).toEqual(["dockTrace"]);
  get('#requestList [data-req="VM-01"]').click();
  get(".wb-tabs [data-dock=integrity]").click();
  expect(get("#intReqTag").textContent).toBe("VM-01");
  expect(get("#intSteps").childElementCount).toBe(6);
  get(".wb-tabs [data-dock=netflow]").click();
  expect(panes()).toEqual(["dockNetflow", "dockGov"]);
  push({ ...snapshot, last_seq: 0, decisions: [] });
  expect(get("#intSteps").childElementCount).toBe(0);
  expect(get("#intReqTag").textContent).not.toContain("VM-01");
});

it("구버전 스냅샷은 무결성과 감사 필드 미지원을 알린다", async () => {
  const { get, visible } = await dashboard("&workbench=1", { decisions: [{ request: "old", action: "PASS" }] });
  get(".wb-tabs [data-dock=integrity]").click();
  expect(get("#intLayers").textContent).toContain("미지원");
  expect(get("#dpState").textContent).toContain("미지원");
  expect(get("#dpSampled").textContent).toBe("—");
  expect(visible(get("#dpAuditLink"))).toBe(false);
});

it("테스트 모드에서는 모의 결과를 구별하고 감사자 링크를 숨긴다", async () => {
  const { get, visible } = await dashboard("&workbench=1&testmode=1", {
    ...snapshot, test_mode: true, dp_audit: { ...snapshot.dp_audit, simulated: true },
    decisions: [{ ...decision, integrity: { ...decision.integrity, simulated: true } }],
  });
  get(".wb-tabs [data-dock=integrity]").click();
  expect(get("#intReqTag").textContent).toContain("모의");
  expect(get("#dpState").textContent).toContain("모의");
  expect(visible(get("#dpAuditLink"))).toBe(false);
});

it("일반 관제는 요청 추적을 먼저 열고 기존 탭으로 전환한다", async () => {
  const { get, visible, panes } = await dashboard("");
  expect(visible(get(".wb-tabs"))).toBe(false);
  expect(panes()).toEqual(["dockTrace"]);
  get("#dockTabs [data-dock=integrity]").click();
  expect(panes()).toEqual(["dockIntegrity"]);
});
