// 실시간 관제: 증분 결과를 맨 위에 합쳐 새 행을 강조하고, 가장 최근 요청의 멈춘 단계·코드 설명을 보이며, 자료가 끊기면 '연결 끊김'을 보인다.
import { render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { App } from "../pathctl/src/App";
import { mergeLive } from "../pathctl/src/pages/LivePage";
import { codeInfo } from "../shared/codes";
import type { LiveRequest, LiveView, TraceStep } from "../shared/types/api";
import { FIXTURES, login, mockFetch } from "./helpers";

const REF_A = "a".repeat(64);
const REF_B = "b".repeat(64);

function step(stage: TraceStep["stage"], verdict: TraceStep["verdict"], codes: string[] = []): TraceStep {
  return {
    stage,
    source: "core",
    verdict,
    codes,
    controls: [],
    transport: "ohttp",
    relay_id: null,
    dest_id: "ext-ai",
    key_id: 1,
    resp_kind: null,
    latency_ms: 1,
    policy_version: "p-test",
    ts: 1796336670,
  };
}

function req(ref: string, seq: number, verdict: LiveRequest["verdict"], steps: TraceStep[], codes: string[] = []): LiveRequest {
  return {
    request_ref: ref,
    seq,
    last_stage: steps[steps.length - 1]?.stage ?? "auth",
    verdict,
    codes,
    dest_id: "ext-ai",
    transport: "ohttp",
    ohttp: true,
    policy_version: "p-test",
    first_ts: 1796336670,
    ts: 1796336671,
    steps,
  };
}

const PASSED = req(REF_A, 9, "pass", FIXTURES.trace.steps as TraceStep[]);
const BLOCKED = req(REF_B, 14, "block", [step("auth", "pass"), step("format", "pass"), step("dlp", "block", ["I-EVD", "B-GRD"])], ["B-GRD", "I-EVD"]);

function view(over: Partial<LiveView>): LiveView {
  return {
    epoch: "0a1b2c3d",
    seq: 9,
    reset: true,
    now: 1796336672,
    policy_version: "p-test",
    transport_mode: "ohttp_required",
    requests: [],
    minute: { window_s: 60, requests: 1, block: 0, hold: 0, error: 0 },
    destinations: [
      { dest_id: "ext-ai", status: "active", reason_code: null, by: null, at: null },
      { dest_id: "int-ai", status: "suspended", reason_code: "D-DRF", by: "auto", at: 1796336600 },
    ],
    ...over,
  };
}

describe("실시간 관제", () => {
  it("증분 결과를 맨 위에 합친다(reset 이면 처음부터)", () => {
    const first = mergeLive([], view({ requests: [PASSED] }));
    expect(first.map((r) => r.request_ref)).toEqual([REF_A]);
    const next = mergeLive(first, view({ reset: false, seq: 14, requests: [BLOCKED] }));
    expect(next.map((r) => r.request_ref)).toEqual([REF_B, REF_A]);
    const same = mergeLive(next, view({ reset: false, seq: 14, requests: [] }));
    expect(same).toBe(next);
    const restarted = mergeLive(next, view({ epoch: "ffff0000", reset: true, seq: 1, requests: [] }));
    expect(restarted).toEqual([]);
  });

  it("새 요청을 맨 위에 강조하고 가장 최근 요청의 멈춘 단계와 코드 설명을 보인다", async () => {
    let calls = 0;
    const seen: string[] = [];
    mockFetch((path) => {
      if (!path.startsWith("/v1/pathmon/live")) return undefined;
      seen.push(path);
      calls += 1;
      if (calls === 1) return { body: view({ requests: [PASSED] }) };
      if (calls === 2) return { body: view({ reset: false, seq: 14, requests: [BLOCKED], minute: { window_s: 60, requests: 2, block: 1, hold: 0, error: 0 } }) };
      return { body: view({ reset: false, seq: 14, requests: [], minute: { window_s: 60, requests: 2, block: 1, hold: 0, error: 0 } }) };
    });
    window.location.hash = "#/live";
    login();
    render(<App />);
    const latest = await screen.findByTestId("live-latest");
    expect(latest.getAttribute("data-ref")).toBe(REF_A);
    await waitFor(() => expect(screen.getByTestId("live-latest").getAttribute("data-ref")).toBe(REF_B), { timeout: 4000 });
    // 두 번째 조회부터 since·epoch 로 증분만 받는다
    expect(seen[1]).toContain("since=9");
    expect(seen[1]).toContain("epoch=0a1b2c3d");
    const card = screen.getByTestId("live-latest");
    expect(card.querySelector(".live-where")?.textContent).toContain("멈춘 단계: DLP(차단)");
    expect(card.querySelector('[data-stage="dlp"]')?.className).toContain("tone-bad");
    expect(card.querySelector('[data-stage="certificate"]')?.className).toContain("tone-idle");
    expect(within(card).getByText(codeInfo("B-GRD")?.meaning ?? "B-GRD")).toBeTruthy();
    // 새 행 표시는 행이 그려진 다음 효과에서 붙으므로(한 번 더 그림) 기다린다
    await waitFor(() => {
      const rows = screen.getAllByRole("button", { name: /요청 .* 추적/ });
      expect(rows[0]?.getAttribute("aria-label")).toContain("bbbbbbbbbbbb");
      expect(rows[0]?.className).toContain("row-new");
    });
    const rows = screen.getAllByRole("button", { name: /요청 .* 추적/ });
    expect(rows[1]?.className ?? "").not.toContain("row-new");
    // 목적지 정지 사유와 재개 승인 링크(관리자 토큰이 있을 때)
    const dests = screen.getByTestId("live-dests");
    expect(within(dests).getByText("정지")).toBeTruthy();
    expect(within(dests).getByText(/자동 정지/)).toBeTruthy();
    expect(screen.getByTestId("live-approvals").getAttribute("href")).toBe("#/risk");
    expect(screen.queryByTestId("live-down")).toBeNull();
  });

  it("자료가 끊기면 '연결 끊김'을 맨 위에 보인다", async () => {
    let calls = 0;
    mockFetch((path) => {
      if (!path.startsWith("/v1/pathmon/live")) return undefined;
      calls += 1;
      if (calls === 1) return { body: view({ requests: [PASSED] }) };
      return { status: 502, body: { error: "upstream_unavailable" } };
    });
    window.location.hash = "#/live";
    login();
    render(<App />);
    await screen.findByTestId("live-latest");
    const down = await screen.findByTestId("live-down", {}, { timeout: 4000 });
    expect(down.textContent).toContain("연결 끊김");
    expect(down.getAttribute("role")).toBe("alert");
    // 마지막으로 받은 자료는 그대로 둔다
    expect(screen.getByTestId("live-latest").getAttribute("data-ref")).toBe(REF_A);
  });

  it("메뉴에 '실시간'이 있다", async () => {
    mockFetch((path) => (path.startsWith("/v1/pathmon/live") ? { body: view({}) } : undefined));
    window.location.hash = "#/live";
    login();
    render(<App />);
    expect(await screen.findByRole("link", { name: "실시간" })).toBeTruthy();
    expect(await screen.findByText(/pathmon 이 받은 요청이 아직 없다/)).toBeTruthy();
  });
});
