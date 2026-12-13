// 화면별: 흐름도 명세(NFR-USE-03 첫째 가시화)와 '구간별 노출 정보', OHTTP 상태, 승인 버튼(control 승인 API), 정책 승인 목록, 준비 중 메뉴.
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { App as AdminApp } from "../admin/src/App";
import { rowDetail } from "../admin/src/pages/AuditPage";
import { exportPath } from "../admin/src/pages/EvidencePage";
import { proposalText } from "../admin/src/pages/DpAuditPage";
import { allowedActions, stateText, terminalSignCommands } from "../admin/src/pages/TerminalsPage";
import { otherCodes, v3Rows } from "../admin/src/pages/VerdictDetail";
import { App } from "../pathctl/src/App";
import { conditionEvidence } from "../pathctl/src/pages/ConditionsPage";
import { buildFlow, relayPair } from "../pathctl/src/pages/FlowPage";
import { mergeHistory, proposalDetail } from "../pathctl/src/pages/RiskPage";
import { stageEvidence } from "../shared/components/VerdictEvidence";
import type {
  ActionsView,
  AdminAuditRow,
  ApprovalsView,
  AuditView,
  ConditionsView,
  ControlProposal,
  DpProposalRow,
  EvidenceExport,
  FlowView,
  OhttpView,
  RulesView,
  TerminalRow,
  VerdictRecord,
} from "../shared/types/api";
import { FIXTURES, login, mockFetch } from "./helpers";

describe("흐름도", () => {
  it("egress → 주 릴레이 선에 message/ohttp-req·key_id·주 릴레이를 싣고 예비 릴레이 B 는 점선이다", () => {
    const { nodes, edges } = buildFlow(FIXTURES.flow as unknown as FlowView, FIXTURES.ohttp as unknown as OhttpView);
    const er = edges.find((e) => e.id === "egress-relay");
    expect(er?.lines.join(" ")).toMatch(/message\/ohttp-req \d+건 · key_id 1/);
    expect(er?.lines.join(" ")).toContain("주 릴레이 relay-a");
    expect(nodes.find((n) => n.id === "relay")?.title).toBe("주 릴레이 relay-a");
    expect(nodes.find((n) => n.id === "relay")?.meta?.join(" ")).toContain("relay-co-a");
    const b = nodes.find((n) => n.id === "relay-b");
    expect(b?.dashed).toBe(true);
    expect(b?.title).toBe("예비 릴레이 relay-b");
    expect(b?.meta?.join(" ")).toContain("relay-co-b");
    expect(edges.filter((e) => e.dashed)).toHaveLength(2);
    expect(edges.find((e) => e.id === "relay-node")?.tone).toBe("bad");
  });

  it("주 릴레이가 PC05 이상이면 빨강이고, 전환된 판에서는 B 가 주 릴레이다(자동 전환 없음)", () => {
    const flow = FIXTURES.flow as unknown as FlowView;
    const bad: FlowView = { ...flow, relays: flow.relays.map((r) => (r.primary ? { ...r, pc05: "bad" as const } : r)) };
    expect(buildFlow(bad, null).nodes.find((n) => n.id === "relay")?.tone).toBe("bad");
    const switched: FlowView = {
      ...flow,
      primary_relay: "relay-b",
      relays: flow.relays.map((r) => ({ ...r, role: r.relay_id === "relay-b" ? ("primary" as const) : ("backup" as const), primary: r.relay_id === "relay-b" })),
    };
    expect(relayPair(switched).primary?.relay_id).toBe("relay-b");
    expect(relayPair(switched).backup?.relay_id).toBe("relay-a");
    expect(buildFlow(switched, null).edges.find((e) => e.id === "egress-relay")?.lines.join(" ")).toContain("주 릴레이 relay-b");
  });

  it("릴레이 A·B 표는 역할·운영 주체·PC05 창을 보이고 전환 단추는 없다", async () => {
    login();
    mockFetch();
    window.location.hash = "#/flow";
    render(<App />);
    const table = await screen.findByTestId("relay-table");
    expect(within(table).getByText("relay-co-b")).toBeTruthy();
    expect(within(table).getByText("예비")).toBeTruthy();
    expect(within(table).getByText(/최근 60초 4건 · 오류 0% · p95 412ms/)).toBeTruthy();
    expect(within(table).queryByRole("button")).toBeNull();
  });

  it("구간을 고르면 그 구간의 '구간별 노출 정보' 표를 연다", async () => {
    login();
    mockFetch();
    render(<App />);
    const row = await screen.findByRole("button", { name: "릴레이 → 외부 노드 구간 보기" });
    fireEvent.click(row);
    const sees = await screen.findByTestId("sees-table");
    expect(within(sees).getByText(/구간별 노출 정보 · 릴레이 → 외부 노드/)).toBeTruthy();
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
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("다른 관리자가 승인해야 합니다.");
    expect(alert.textContent).not.toContain("GOV-POL-01");
  });

  it("PC03 핀 갱신 제안은 관측한 key_id 와 키 설정 해시(공개 값)를 보이고, 구현 표시는 송신 검사와 같다", async () => {
    login();
    mockFetch();
    window.location.hash = "#/risk";
    render(<App />);
    expect(await screen.findByText(/key_id 2 ·/)).toBeTruthy();
    expect(screen.getByText("핀 갱신(PC03)")).toBeTruthy();
    const implemented = (FIXTURES.rules as unknown as RulesView).rules.filter((r) => r.implemented).map((r) => r.rule_id);
    expect(implemented).toEqual(["PC01", "PC02", "PC03", "PC04", "PC05", "PC06", "PC07", "PC08", "PC09"]);
  });

  it("PC05 릴레이 전환 제안은 대기로 보이고 '초안으로 불러오기' 는 control 초안만 만든다(반영된 제안은 단추 없음)", async () => {
    login();
    const calls = mockFetch((path, method) =>
      method === "POST" && path === "/admin/policy/drafts" ? { status: 201, body: { draft: FIXTURES.policyDraft.draft } } : undefined,
    );
    window.location.hash = "#/risk";
    render(<App />);
    expect(await screen.findByText("relay-a → relay-b(운영 주체 relay-co-b)")).toBeTruthy();
    expect(screen.getByText("릴레이 전환(PC05)")).toBeTruthy();
    expect(screen.getByText(/반영됨\(p-2026-12-04-lab-1-pin-1\)/)).toBeTruthy();
    const buttons = screen.getAllByRole("button", { name: "초안으로 불러오기" });
    expect(buttons).toHaveLength(1);
    fireEvent.click(buttons[0]!);
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path === "/admin/policy/drafts")).toBe(true));
    const post = calls.find((c) => c.method === "POST" && c.path === "/admin/policy/drafts");
    const sw = (FIXTURES.actions as unknown as ActionsView).proposals.find((p) => p.kind === "switch_relay");
    expect(post?.body).toEqual({ from_proposal: sw?.proposal_id, reason: "경로 관제 제안 검토" });
    expect(calls.some((c) => c.method === "POST" && c.path.includes("/sign"))).toBe(false);
  });

  it("제안 근거 값은 공개 값·라벨·건수만 보인다", () => {
    const hold: ControlProposal = {
      proposal_id: 9, rule_id: "PC07", kind: "hold_destination", dest_id: "ext-ai", reason_code: "D-EVI", ts: 1, requires: "-", applied: false,
      detail: { window_s: 600, samples: 5, violations: 2, ratio: 0.4 },
    };
    expect(proposalDetail(hold)).toBe("최근 600초 반입 5건 중 증거 위반 2건(40%)");
  });

  it("자동 동작과 승인 이력을 시각 순으로 합친다", () => {
    const rows = mergeHistory(FIXTURES.actions as unknown as ActionsView, FIXTURES.approvals as unknown as ApprovalsView);
    expect(rows.length).toBeGreaterThan(5);
    expect(rows.every((r, i) => i === 0 || (rows[i - 1]?.ts ?? 0) >= r.ts)).toBe(true);
    expect(rows.find((r) => r.key === "a1")?.detail).toContain("적용 주체 core");
  });
});

describe("비식별 조건판", () => {
  it("C1~C4 상태와 근거(라벨·건수)를 보인다", async () => {
    login();
    mockFetch();
    window.location.hash = "#/conditions";
    render(<App />);
    const board = await screen.findByTestId("conditions");
    for (const id of ["C1", "C2", "C3", "C4"]) expect(within(board).getByText(id)).toBeTruthy();
    const view = FIXTURES.conditions as unknown as ConditionsView;
    const c1 = view.conditions.find((c) => c.id === "C1")!;
    expect(conditionEvidence(c1)).toContain("relay-a(주, relay-co-a)");
    expect(conditionEvidence(view.conditions.find((c) => c.id === "C3")!)).toContain("송신 검사 path·key·idn");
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

  it("조회한 판정만 집계하고 요청별 검사 결과와 기존 세부 항목을 확인한다", async () => {
    login();
    mockFetch();
    window.location.hash = "#/verdicts";
    render(<AdminApp />);
    const summary = await screen.findByRole("region", { name: "최근 판정 요약" });
    expect(within(summary).getByText("조회된 요청").nextElementSibling?.textContent).toBe("5건");
    expect(within(summary).getByText("외부 AI 허용").nextElementSibling?.textContent).toBe("2건");
    expect(within(summary).getByText("차단").nextElementSibling?.textContent).toBe("3건");
    const preview = screen.getByRole("complementary", { name: "선택한 요청" });
    expect(within(preview).getByText("응답 검사").nextElementSibling?.textContent).toBe("차단");
    const second = screen.getAllByRole("button", { name: /^요청 .* 선택$/ })[1]!;
    fireEvent.keyDown(second, { key: "Enter" });
    expect(within(preview).getByText("응답 검사").nextElementSibling?.textContent).toBe("건너뜀");
    fireEvent.click(screen.getByRole("button", { name: "세부 항목 보기" }));
    expect(screen.getByRole("columnheader", { name: "검사 범위표 버전" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "요약 보기" }));
    expect(screen.getAllByRole("button", { name: /^요청 .* 선택$/ })[1]!.getAttribute("aria-selected")).toBe("true");
    fireEvent.click(screen.getByRole("button", { name: "판정 근거와 처리 단계" }));
    expect(window.location.hash).toContain(FIXTURES.verdicts.records[1]!.request_ref);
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

  it("정책 화면은 /admin 정본 경로로 판·승인서·근거·초안·판 이력·범위표 현황을 보인다", async () => {
    login();
    const calls = mockFetch();
    window.location.hash = "#/policy";
    render(<AdminApp />);
    expect(await screen.findByText("목적지 승인 목록")).toBeTruthy();
    expect(calls.some((c) => c.path === "/admin/policy")).toBe(true);
    expect(calls.some((c) => c.path.startsWith("/v1/policy"))).toBe(false);
    const approval = FIXTURES.policy.approval;
    expect(approval).toBeTruthy();
    expect((await screen.findByTestId("approval-summary")).textContent).toContain(approval?.draft_id ?? "?");
    expect(screen.getByText("최근 정책 적용 거부 기록이 없습니다.")).toBeTruthy();
    // 근거: 기준 판 항목과 승인 초안으로 더한 공개 모델
    expect(screen.getAllByText(/기준 판\(프로비저닝\)/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(new RegExp(`초안 ${approval?.draft_id}`)).length).toBeGreaterThan(0);
    // 초안 목록 → 승인됨 초안을 고르면 차이와 관리 PC 서명 명령(서명 단추 없음)
    const drafts = FIXTURES.policyDrafts.drafts;
    const approvedId = FIXTURES.policyDraft.draft.draft_id;
    expect(await screen.findByRole("button", { name: `초안 ${approvedId}` })).toBeTruthy();
    expect(drafts.some((d) => d.status === "pending")).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: `초안 ${approvedId}` }));
    const detail = await screen.findByTestId("draft-detail");
    expect(within(detail).getByText("transport.mode")).toBeTruthy();
    expect((await screen.findByTestId("sign-on-pc")).textContent).toContain(`policy-sign ${approvedId}`);
    expect(screen.queryByRole("button", { name: /서명/ })).toBeNull();
    // 판 이력과 범위표(기본값 칸 판정 건수)
    expect(await screen.findByText("정책 판 이력")).toBeTruthy();
    expect((await screen.findByTestId("defaults-used")).textContent).toContain(`${FIXTURES.dlpScope.usage?.with_defaults}건`);
    expect(screen.getAllByText("기본값").length).toBeGreaterThan(0);
  });

  it("정책 화면의 승인 단추는 /admin 승인 API 를 부르고 GOV-POL-01 거부를 설명한다", async () => {
    login();
    const pending = FIXTURES.policyDrafts.drafts.find((d) => d.status === "pending");
    expect(pending).toBeTruthy();
    const id = pending?.draft_id ?? "D0000";
    const calls = mockFetch((path, method) => {
      if (path === `/admin/policy/drafts/${id}`) return { body: { ...FIXTURES.policyDraft, draft: pending, approval: null } };
      if (path === `/admin/policy/drafts/${id}/approve` && method === "POST")
        return { status: 403, body: { error: { code: "GOV-POL-01", message: "작성자와 승인자가 같은 계정" } } };
      return undefined;
    });
    window.location.hash = "#/policy";
    render(<AdminApp />);
    fireEvent.click(await screen.findByRole("button", { name: `초안 ${id}` }));
    fireEvent.click(await screen.findByRole("button", { name: /승인\(작성자와 다른 관리자\)/ }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path === `/admin/policy/drafts/${id}/approve`)).toBe(true));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("다른 관리자가 승인해야 합니다.");
    expect(alert.textContent).not.toContain("GOV-POL-01");
  });

  it("적재 거부(Rejected)면 이전 판을 쓴다고 알린다", async () => {
    login();
    const rejected = {
      ...FIXTURES.policy,
      loader: { ...FIXTURES.policy.loader, rejected: 1, last_rejection: { at: 1796845700, kind: "verify", reason: "서명 확인 실패", file_sha256: "f".repeat(64), issue: 9, policy_version: "p-x", draft_id: null } },
    };
    mockFetch((path) => (path === "/admin/policy" ? { body: rejected } : undefined));
    window.location.hash = "#/policy";
    render(<AdminApp />);
    const alert = await screen.findByText(/정책 적용 거부\(/);
    expect(alert.textContent).toContain(`기존 정책(${FIXTURES.policy.policy_version}`);
  });

  it("판정 기록 상세는 고른 단계에 보인 코드를 다른 칸에 되풀이하지 않는다", () => {
    const r = FIXTURES.verdict as unknown as VerdictRecord;
    const stage = r.stages.find((s) => s.codes.length > 0);
    expect(stage).toBeTruthy();
    const rest = otherCodes(r, stage?.stage ?? "");
    expect(rest.some((c) => stage?.codes.includes(c))).toBe(false);
    expect(rest.length + new Set(stage?.codes).size).toBeGreaterThanOrEqual(new Set(r.codes).size);
  });

  it("사용자·역할은 메뉴와 준비 중 안내만 있다", async () => {
    login();
    mockFetch();
    window.location.hash = "#/users";
    render(<AdminApp />);
    expect(screen.getAllByText("준비 중").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByRole("heading", { name: "사용자·역할" })).toBeTruthy();
  });

  it("단말 화면은 control 단말 목록 API 로 상태·이유·서명 정책 칸을 보이고 단말 참조값만 쓴다(D4)", async () => {
    login();
    const calls = mockFetch();
    window.location.hash = "#/terminals";
    render(<AdminApp />);
    const row = FIXTURES.terminals.terminals[1]!;
    const badge = await screen.findByTestId(`terminal-state-${row.terminal_ref.slice(0, 12)}`);
    expect(badge.textContent).toBe(stateText(row as TerminalRow));
    expect(badge.textContent).toContain("미확인");
    expect(screen.getByTestId("terminal-enforce").textContent).toContain("B-DEV");
    expect(screen.getByTestId("terminal-counts").textContent).toBe("허용 0 · 미확인 1 · 시한 초과 0 · 격리 1");
    expect(screen.getByText("불일치")).toBeTruthy();
    expect(calls.some((c) => c.path === "/v1/terminals")).toBe(true);
    expect(document.body.textContent).not.toContain("TERM-LAB");
  });

  it("단말 화면은 서명 단말 정책·격리 제안·고정 동작 초안·2인 승인을 보이고 서명 단추는 없다(D5)", async () => {
    login();
    const calls = mockFetch((path, method) =>
      method === "POST" && path.startsWith("/admin/terminal")
        ? { status: path.endsWith("/approve") ? 200 : 201, body: { draft: { ...FIXTURES.terminalDrafts.drafts[0], status: path.endsWith("/approve") ? "approved" : "pending" } } }
        : undefined,
    );
    window.location.hash = "#/terminals";
    render(<AdminApp />);
    const isolated = FIXTURES.terminals.terminals[0]!;
    const badge = await screen.findByTestId(`terminal-state-${isolated.terminal_ref.slice(0, 12)}`);
    expect(badge.textContent).toBe("격리 · 서명된 단말 정책에 따라 격리했습니다.");
    expect(screen.getByTestId("terminal-policy").textContent).toContain("발행 2(T0001) · 격리 1 · 폐기 0");
    const sugg = screen.getByTestId("terminal-suggestions");
    expect(sugg.textContent).toContain("4건(기준 3)");
    fireEvent.click(within(sugg).getByRole("button", { name: "격리 초안" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/actions"))).toBe(true));
    const created = calls.find((c) => c.method === "POST" && c.path.endsWith("/actions"))!;
    expect(created.path).toBe(`/admin/terminals/${FIXTURES.terminals.suggestions[0]!.terminal_ref}/actions`);
    expect(created.body).toMatchObject({ action: "isolate", origin: "advisor" });
    // 격리된 단말 줄을 고르면 해제·세션 종료·공지·폐기만(허용·격리 단추 없음)
    fireEvent.click(screen.getByRole("button", { name: `단말 ${isolated.terminal_ref.slice(0, 12)}…` }));
    const actions = await screen.findByTestId("terminal-actions");
    expect(within(actions).getAllByRole("button").map((b) => b.textContent)).toEqual(["격리 해제", "세션 종료", "공지", "인증서 폐기"]);
    expect(allowedActions({ policy_state: "isolated", cert_revoked: true })).toEqual(["notice"]);
    const drafts = await screen.findByTestId("terminal-drafts");
    await within(drafts).findByText("T0002");
    fireEvent.click(within(drafts).getByRole("button", { name: "승인" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path === "/admin/terminal-drafts/T0002/approve")).toBe(true));
    expect(document.body.textContent).not.toMatch(/서명하기|sign now/);
    expect(terminalSignCommands("T0002")).toEqual(["n2sf.ps1 terminal-sign T0002", "python -m lab.tools.terminal_ctl sign T0002"]);
    expect(document.body.textContent).not.toContain("TERM-LAB");
  });

  it("판 3 기록이면 반입 라벨·반입 검사·키 ID 를 보이고, 옛 판 기록에는 그 칸을 두지 않는다", () => {
    const old = FIXTURES.verdict as unknown as VerdictRecord;
    expect(v3Rows(old)).toEqual([]);
    const v3 = {
      ...old,
      record_version: "3",
      ref_kid: "HMAC-02",
      response_label: { grade: "S", basis: "inherit_request", turn_ref: "a".repeat(64), floor_before: "O", floor_after: "S" },
      inbound_scan: { status: "no_result", source: null, result_ref: null },
    } as VerdictRecord;
    const rows = v3Rows(v3);
    expect(rows.map(([k]) => k)).toEqual(["기록 판", "참조값 키 ID", "반입 라벨", "반입 검사(CDS·백신)"]);
    expect(rows[3]?.[1]).toBe("결과 없음");
  });
});

const EXPORT: EvidenceExport = {
  export_version: "1",
  generated_at: 1796336670.5,
  policy_version: "p-2026-12-04-lab-1",
  dictionary_version: "1",
  record_version: "3",
  period: { since: null, until: null },
  records: 3,
  location: { store: "core", verdicts: "audit.jsonl", grade_history: "grade_history.jsonl", segments: [] },
  controls: [
    {
      control_id: "IF-14",
      confirmed: true,
      scope: "B-GRD",
      count: 2,
      by_action: { BLOCK: 2 },
      by_code: { "B-GRD": 2 },
      recent: [{ request_ref: "1".repeat(64), ts: 1796336600, action: "BLOCK", codes: ["B-GRD"], location: "audit.jsonl@0" }],
      location: "audit.jsonl",
    },
    { control_id: "부록 1 확인 필요", confirmed: false, scope: "부록 1 확인 필요", count: 1, by_action: { BLOCK: 1 }, by_code: { "B-ERR": 1 }, recent: [], location: "audit.jsonl" },
  ],
  digest: "d".repeat(64),
};

describe("증적 내보내기·조작 기록", () => {
  it("기간을 붙여 내보내기 경로를 만든다", () => {
    expect(exportPath("csv", "all")).toBe("/v1/evidence/export?format=csv&recent=5");
    expect(exportPath("json", "1h", 1_000_000_000)).toBe("/v1/evidence/export?format=json&recent=5&since=996400");
  });

  it("미리 보기는 누를 때만 부르고 통제 ID 별 건수·확인 상태·위치를 보인다. 내려받기는 첨부 파일만 받고 임시 주소를 거둔다", async () => {
    login();
    const calls = mockFetch((path) => {
      if (path.startsWith("/v1/evidence/export?format=json")) return { body: EXPORT };
      if (path.startsWith("/v1/evidence/export?format=csv")) return { body: "control_id\n", contentType: "text/csv; charset=utf-8" };
      return undefined;
    });
    const created = vi.fn(() => "blob:x");
    const revoked = vi.fn();
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: created, revokeObjectURL: revoked }));
    window.location.hash = "#/export";
    render(<AdminApp />);
    await screen.findByRole("heading", { name: "검증 자료 내보내기" });
    expect(calls.some((c) => c.path.startsWith("/v1/evidence"))).toBe(false); // 자동으로 부르지 않는다(조회 기록)
    fireEvent.click(screen.getByRole("button", { name: "미리 보기" }));
    expect((await screen.findByTestId("export-digest")).textContent).toContain("dddd");
    expect(screen.getByText("통제 기준 원문 확인 완료")).toBeTruthy();
    expect(screen.getAllByText("부록 1 확인 필요").length).toBeGreaterThan(0);
    expect(screen.getByText(/audit\.jsonl@0/)).toBeTruthy();
    // 첨부 헤더가 없으면 받지 않는다
    fireEvent.click(screen.getByRole("button", { name: "CSV 내려받기" }));
    expect(await screen.findByText("응답에 내려받을 파일이 없습니다.")).toBeTruthy();
    expect(created).not.toHaveBeenCalled();
  });

  it("내려받기 응답이 첨부 파일이면 저장하고 임시 주소를 바로 거둔다", async () => {
    login();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("control_id\n", {
        status: 200,
        headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": 'attachment; filename="n2sf-evidence-20261210T000000Z.csv"', "x-n2sf-export-sha256": "e".repeat(64) },
      })),
    );
    const created = vi.fn(() => "blob:x");
    const revoked = vi.fn();
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: created, revokeObjectURL: revoked }));
    window.location.hash = "#/export";
    render(<AdminApp />);
    const downloads: string[] = [];
    const onDownload = (event: MouseEvent) => {
      if (!(event.target instanceof HTMLAnchorElement) || !event.target.download) return;
      event.preventDefault();
      downloads.push(event.target.download);
    };
    document.addEventListener("click", onDownload);
    try {
      fireEvent.click(await screen.findByRole("button", { name: "CSV 내려받기" }));
      await waitFor(() => expect(downloads).toEqual(["n2sf-evidence-20261210T000000Z.csv"]));
    } finally {
      document.removeEventListener("click", onDownload);
    }
    expect((await screen.findByTestId("export-saved")).textContent).toContain("n2sf-evidence-20261210T000000Z.csv");
    expect(created).toHaveBeenCalledTimes(1);
    expect(revoked).toHaveBeenCalledWith("blob:x");
  });

  it("조작 기록은 사슬 검증 결과와 행위자 참조값·내용을 보인다", async () => {
    login();
    const rows: AdminAuditRow[] = [
      { trail_version: "1", seq: 2, ts: 1796336670, kind: "evidence_export", kid: "CTL-AUDIT-01", prev: "a".repeat(64), mac: "b".repeat(64), actor_ref: "ab12ab12ab12ab12", policy_version: "p-1", format: "csv", records: 3 },
      { trail_version: "1", seq: 1, ts: 1796336600, kind: "suspend", kid: "CTL-AUDIT-01", prev: "0".repeat(64), mac: "a".repeat(64), actor_ref: "cd34cd34cd34cd34", policy_version: "p-1", dest_id: "ext-ai" },
    ];
    const view: AuditView = {
      trail: { trail_version: "1", rows: 2, legacy_rows: 0, head: "b".repeat(64), kid: "CTL-AUDIT-01", broken: null, verify: { ok: true, reason: null, rows: 2, legacy_rows: 0, head: "b".repeat(64) } },
      count: 2,
      rows,
    };
    mockFetch((path) => (path.startsWith("/v1/audit") ? { body: view } : undefined));
    window.location.hash = "#/audit";
    render(<AdminApp />);
    expect((await screen.findByTestId("trail-verify")).textContent).toBe("이상 없음");
    expect(screen.getByText("증적 내보내기", { selector: "td" })).toBeTruthy();
    expect(screen.getByText("ab12ab12ab12ab12")).toBeTruthy();
    expect(rowDetail(rows[1]!)).toBe("dest_id ext-ai");
    expect(rowDetail(rows[0]!)).toBe("format csv · records 3");
  });
});

describe("사후 감사(D7)", () => {
  it("사후 감사 화면은 표본 상태·결과 코드·등록부·기준선 집계·제안을 보이고 원문·토큰 열은 없다", async () => {
    login();
    const calls = mockFetch();
    window.location.hash = "#/dp-audit";
    render(<AdminApp />);
    expect(await screen.findByRole("heading", { name: "사후 감사" })).toBeTruthy();
    const settings = await screen.findByTestId("dp-settings");
    expect(settings.textContent).toContain("하루 상한 5건");
    expect(settings.textContent).toContain("표본 강제 모드");
    const mdl = await screen.findAllByText(/A-MDL/);
    expect(mdl.length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/A-QNT/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/표본 내보내기 완료 · 감사 결과 대기/)).toBeTruthy();
    const agg = await screen.findByTestId("dp-agg-dp-mock-gpt2");
    expect(agg.textContent).toContain("G-OK");
    expect(agg.textContent).toContain("불일치 2/3");
    const prop = FIXTURES.dpProposals.rows[0] as unknown as DpProposalRow;
    expect(screen.getByTestId(`dp-prop-${prop.proposal_id}`).textContent).toBe(proposalText(prop));
    expect(proposalText(prop)).toContain("목적지 정지 제안");
    // 노드 점검 제안(메타데이터 누락 되풀이)은 코드 대신 사유를 보인다
    const nodeCheck = { ...prop, proposal: "check_node", code: undefined, reason: "no_gen_meta", decision: null };
    expect(proposalText(nodeCheck)).toBe(`노드 점검 제안 · ${prop.dest_id} · no_gen_meta · 결정 대기`);
    for (const v of ["samples", "registry", "baseline", "ledger", "proposals"]) {
      expect(calls.some((c) => c.path === `/admin/dp-audit/${v}`)).toBe(true);
    }
    const trust = screen.getByTestId("dp-trust").textContent ?? "";
    expect(trust).toContain("기관 자체 증명");
    for (const n of [1, 2, 3, 4, 5, 6]) expect(trust).toContain(`TC-DP-0${n}`);
    const text = document.body.textContent ?? "";
    expect(text).not.toContain("model_input");
    expect(text).not.toContain("감사표본전용문장");
  });

  it("정지 제안 수락은 control 결정 API 로 가고 사유를 함께 보낸다(사람이 결정)", async () => {
    login();
    const calls = mockFetch((path, method) =>
      method === "POST" && path.startsWith("/admin/dp-audit/proposals/") ? { body: { proposal_id: "dpp-0001", decision: "accept" } } : undefined,
    );
    window.location.hash = "#/dp-audit";
    render(<AdminApp />);
    await screen.findByTestId("dp-prop-dpp-0001");
    fireEvent.change(screen.getByLabelText("결정 사유"), { target: { value: "감사 A-MDL 확인" } });
    fireEvent.click(screen.getByRole("button", { name: "수락" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    const post = calls.find((c) => c.method === "POST")!;
    expect(post.path).toBe("/admin/dp-audit/proposals/dpp-0001/decide");
    expect(post.body).toEqual({ decision: "accept", reason: "감사 A-MDL 확인" });
    expect((await screen.findByTestId("dp-message")).textContent).toContain("dpp-0001: 수락");
  });

  it("판정 상세는 감사 첨부가 있으면 감사 카드(코드 배지·L 문구·첫 불일치·집계)를 보이고, 없으면 카드가 없다", async () => {
    login();
    const ref = FIXTURES.verdict.request_ref;
    mockFetch((path) => (path === `/v1/verdicts/${ref}` ? { body: { ...FIXTURES.verdict, audit: FIXTURES.dpAttachment } } : undefined));
    window.location.hash = `#/verdicts/${ref}`;
    const { unmount } = render(<AdminApp />);
    const card = await screen.findByTestId("audit-card");
    const t = card.textContent ?? "";
    expect(t).toContain("A-MDL");
    expect(within(card).getByTestId("audit-trust").textContent).toBe("L(기관 자체 증명: 악의적 운영자에 대한 암호학적 보장이 아니다)");
    expect(t).toContain("1번째 토큰");
    expect(t).toContain(FIXTURES.dpAttachment.sample_id);
    expect(within(card).getByTestId("audit-aggregate").textContent).toContain("G-OK");
    unmount();
    mockFetch();
    window.location.hash = `#/verdicts/${ref}`;
    render(<AdminApp />);
    await screen.findAllByText(/단계 결과/);
    expect(screen.queryByTestId("audit-card")).toBeNull();
  });
});
