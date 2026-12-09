// 화면별: 흐름도 명세(NFR-USE-03 첫째 가시화)와 '누가 무엇을 보는가', OHTTP 상태, 승인 버튼(control 승인 API), 정책 승인 목록, 12/7 뒤 메뉴.
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { App as AdminApp } from "../admin/src/App";
import { otherCodes } from "../admin/src/pages/VerdictDetail";
import { App } from "../pathctl/src/App";
import { buildFlow } from "../pathctl/src/pages/FlowPage";
import { mergeHistory } from "../pathctl/src/pages/RiskPage";
import { stageEvidence } from "../shared/components/VerdictEvidence";
import type { ActionsView, ApprovalsView, FlowView, OhttpView, RulesView, VerdictRecord } from "../shared/types/api";
import { FIXTURES, login, mockFetch } from "./helpers";

describe("흐름도", () => {
  it("egress → 릴레이 선에 message/ohttp-req·key_id·릴레이를 싣고 릴레이 B 는 점선 대기다", () => {
    const { nodes, edges } = buildFlow(FIXTURES.flow as unknown as FlowView, FIXTURES.ohttp as unknown as OhttpView);
    const er = edges.find((e) => e.id === "egress-relay");
    expect(er?.lines.join(" ")).toMatch(/message\/ohttp-req \d+건 · key_id 1/);
    expect(er?.lines.join(" ")).toContain("relay-lab-1");
    expect(nodes.find((n) => n.id === "relay-b")?.dashed).toBe(true);
    expect(edges.filter((e) => e.dashed)).toHaveLength(2);
    expect(edges.find((e) => e.id === "relay-node")?.tone).toBe("bad");
  });

  it("구간을 고르면 그 구간의 '누가 무엇을 보는가' 표를 연다", async () => {
    login();
    mockFetch();
    render(<App />);
    const row = await screen.findByRole("button", { name: "릴레이 → 외부 노드 구간 보기" });
    fireEvent.click(row);
    const sees = await screen.findByTestId("sees-table");
    expect(within(sees).getByText(/누가 무엇을 보는가: 릴레이 → 외부 노드/)).toBeTruthy();
    expect(within(sees).getByText("node")).toBeTruthy();
  });
});

describe("OHTTP 상태", () => {
  it("key_id, KEM·KDF·AEAD, 건수, 핀·공용 게시값·패딩 상태를 보인다", async () => {
    login();
    mockFetch();
    window.location.hash = "#/ohttp";
    render(<App />);
    expect((await screen.findByTestId("ohttp-req")).textContent).toBe(String(FIXTURES.ohttp.counts["message/ohttp-req"]));
    expect(screen.getAllByText(/DHKEM\(X25519/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/AES-128-GCM/).length).toBeGreaterThan(0);
    expect(screen.getAllByText("일치").length).toBe(2); // 핀, 공용 게시값(PC08)
    expect(screen.getByTestId("posting-state").textContent).toBe("일치");
    expect(screen.getByTestId("padding-state").textContent).toBe("끔");
    expect(screen.getByTestId("unencapsulated-window").textContent).toContain("최근 60초 0건");
  });

  it("텔레메트리 전달 카드가 발행기의 사유별 버림과 pathmon 거부 사유를 보인다(R2-M2)", async () => {
    login();
    mockFetch();
    window.location.hash = "#/ohttp";
    render(<App />);
    expect((await screen.findByTestId("dropped-core")).textContent).toBe(String(FIXTURES.delivery.emitters.core.dropped));
    expect(screen.getAllByText(/큐 가득 참 2/).length).toBeGreaterThan(0);
    expect((await screen.findByTestId("receiver-rejected")).textContent).toMatch(/재전송 1/);
    const coreRow = screen.getByText("core", { exact: true }).closest("tr")!;
    expect(within(coreRow).getAllByRole("cell").at(-2)?.textContent).toBe("1");
    expect(screen.getByRole("columnheader", { name: "봉인 저장소 쓰기 실패" })).toBeTruthy();
    expect(within(coreRow).getByRole("cell", { name: "있음" })).toBeTruthy();
  });
});

describe("위험·통제", () => {
  it("승인 버튼은 control 의 승인 API 를 부르고 GOV-POL-01 거부를 알린다", async () => {
    login();
    const calls = mockFetch((path, method) =>
      method === "POST" && path === "/v1/approvals/99/approve" ? { status: 403, body: { error: { code: "GOV-POL-01", message: "작성자와 승인자가 같은 계정" } } } : undefined,
    );
    window.location.hash = "#/risk";
    render(<App />);
    expect(await screen.findByText(/적용 주체 core/)).toBeTruthy();
    const approve = await screen.findByRole("button", { name: "승인" });
    fireEvent.click(approve);
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path === "/v1/approvals/99/approve")).toBe(true));
    expect((await screen.findByRole("alert")).textContent).toContain("GOV-POL-01");
  });

  it("PC03 핀 갱신 제안은 관측한 key_id 와 키 설정 해시(공개 값)를 보이고, 구현 표시는 송신 검사와 같다", async () => {
    login();
    mockFetch();
    window.location.hash = "#/risk";
    render(<App />);
    expect(await screen.findByText(/key_id 2 ·/)).toBeTruthy();
    expect(screen.getByText("핀 갱신(PC03)")).toBeTruthy();
    const implemented = (FIXTURES.rules as unknown as RulesView).rules.filter((r) => r.implemented).map((r) => r.rule_id);
    expect(implemented).toEqual(["PC01", "PC02", "PC03", "PC04", "PC08", "PC09"]);
  });

  it("자동 동작과 승인 이력을 시각 순으로 합친다", () => {
    const rows = mergeHistory(FIXTURES.actions as unknown as ActionsView, FIXTURES.approvals as unknown as ApprovalsView);
    expect(rows.length).toBeGreaterThan(5);
    expect(rows.every((r, i) => i === 0 || (rows[i - 1]?.ts ?? 0) >= r.ts)).toBe(true);
    expect(rows.find((r) => r.key === "a1")?.detail).toContain("적용 주체 core");
  });
});

describe("관리 대시보드", () => {
  it("판정 기록 v2는 구성요소 행에 해당 규칙 ID를 표시한다", () => {
    const previous = FIXTURES.verdict as unknown as VerdictRecord;
    const record: VerdictRecord = {
      ...previous,
      record_version: "2",
      detail: {
        ...previous.detail,
        components: [{ cid: "c1", kind: "free_text", grade: "S", basis_kind: "author", basis_hash: "0".repeat(64), rule_ids: ["LAW-RRN"] }],
      },
    };
    render(<>{stageEvidence(record, "dlp")}</>);
    const row = screen.getByRole("row", { name: /c1 free_text/ });
    expect(within(row).getByText("LAW-RRN")).toBeTruthy();
  });

  it("정책 화면은 목적지 상한·승인 노드 키·모델 해시·상태를 읽기로 보인다", async () => {
    login();
    mockFetch();
    window.location.hash = "#/policy";
    render(<AdminApp />);
    expect(await screen.findByText("목적지 승인 목록")).toBeTruthy();
    const dest = FIXTURES.policy.destinations[0];
    expect(screen.getAllByText(dest?.approved_node_kids[0] ?? "없음", { exact: false }).length).toBeGreaterThan(0);
    expect(screen.getAllByRole("img", { name: /등급/ }).length).toBeGreaterThan(0);
  });

  it("판정 기록 상세는 고른 단계에 보인 코드를 다른 칸에 되풀이하지 않는다", () => {
    const r = FIXTURES.verdict as unknown as VerdictRecord;
    const stage = r.stages.find((s) => s.codes.length > 0);
    expect(stage).toBeTruthy();
    const rest = otherCodes(r, stage?.stage ?? "");
    expect(rest.some((c) => stage?.codes.includes(c))).toBe(false);
    expect(rest.length + new Set(stage?.codes).size).toBeGreaterThanOrEqual(new Set(r.codes).size);
  });

  it("단말·사용자·역할·증적 내보내기는 메뉴와 12/7 뒤 안내만 있다", async () => {
    login();
    mockFetch();
    window.location.hash = "#/terminals";
    render(<AdminApp />);
    expect(screen.getAllByText("12/7 뒤").length).toBeGreaterThanOrEqual(3);
    expect(screen.getByRole("heading", { name: "단말" })).toBeTruthy();
  });
});
