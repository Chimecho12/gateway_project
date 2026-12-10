// 단말 상태 목록과 단말 제어(FR-OPS-01·FR-OPS-05, FR-ICN-04, IF-UI-02, IF-API-03). 업무망 에이전트 수신이 쓴 단말 상태 등록부를
// control 이 읽어 core 와 같은 판단(허용·미확인·시한 초과·격리)으로 보인다. 단말은 참조값(HMAC)만 보이고 단말 ID 원값·인증서 지문은 없다.
// 단말 제어는 정책 초안과 같은 길이다(결정 4): 이 화면은 고정 동작 초안 작성과 2인 승인(작성자 ≠ 승인자)까지만 하고,
// 서명·배포는 관리 PC 도구가 승인된 초안만 받아 한다. 서명 단말 정책을 에이전트가 받아 적용기(nftables)에 격리 프로필을 건다.
// 이 화면을 여는 것도 조회 기록(terminal_view)에 남으므로 단말 목록은 자동으로 다시 읽지 않는다.
import { useState } from "react";
import { ErrorBanner } from "../../../shared/components/Banner";
import { DataTable } from "../../../shared/components/DataTable";
import { PageHead } from "../../../shared/components/Shell";
import { KeyValues, Loadable, Refresh } from "../../../shared/components/Status";
import { apiPost, describeError } from "../../../shared/api";
import { fmtTime, shortRef } from "../../../shared/format";
import type {
  TerminalAction,
  TerminalDraftList,
  TerminalRow,
  TerminalState,
  TerminalSuggestion,
  TerminalsView,
} from "../../../shared/types/api";
import type { TerminalDraft } from "../../../shared/types/generated";
import { useApi } from "../../../shared/useApi";

export const STATE_LABEL: Record<TerminalState, string> = {
  allowed: "허용",
  unknown: "미확인",
  stale: "시한 초과",
  isolated: "격리",
};
const STATE_TONE: Record<TerminalState, string> = { allowed: "ok", unknown: "bad", stale: "warn", isolated: "bad" };
export const REASON_LABEL: Record<string, string> = {
  ok: "정상 보고",
  no_report: "보고 없음",
  heartbeat_timeout: "heartbeat 시한 초과",
  rules_mismatch: "방화벽 규칙이 적용할 프로필과 다름",
  self_check: "에이전트 자체 점검 실패",
  cert_mismatch: "다른 인증서의 보고",
  registry_error: "등록부 읽기 오류",
  policy_isolated: "서명 단말 정책으로 격리",
  policy_revoked: "서명 단말 정책으로 인증서 폐기",
};

export const ACTION_LABEL: Record<TerminalAction, string> = {
  allow: "허용",
  isolate: "격리",
  release: "격리 해제",
  end_session: "세션 종료",
  refresh_list: "목록 갱신",
  notice: "공지",
  revoke_cert: "인증서 폐기",
};

export const TDRAFT_STATUS: Record<TerminalDraft["status"], { tone: string; label: string }> = {
  pending: { tone: "warn", label: "승인 대기" },
  approved: { tone: "info", label: "승인됨(서명 대기)" },
  deployed: { tone: "ok", label: "배포됨" },
  rejected: { tone: "idle", label: "거절" },
  expired: { tone: "idle", label: "승인 만료" },
  corrupt: { tone: "bad", label: "파일 손상" },
};

export function stateText(r: Pick<TerminalRow, "state" | "reason">): string {
  return `${STATE_LABEL[r.state] ?? r.state} · ${REASON_LABEL[r.reason] ?? r.reason}`;
}

/** 지금 단말 정책 항목으로 고를 수 있는 고정 동작(control 의 앞 조건과 같다). 폐기한 단말은 공지만 */
export function allowedActions(r: Pick<TerminalRow, "policy_state" | "cert_revoked">): TerminalAction[] {
  if (r.cert_revoked) return ["notice"];
  if (r.policy_state === "isolated") return ["release", "end_session", "notice", "revoke_cert"];
  return ["isolate", "end_session", "refresh_list", "notice", "revoke_cert"];
}

/** 승인된 단말 초안을 관리 PC 에서 서명·배포하는 명령(실제 VM: n2sf.ps1, 실습: lab.tools.terminal_ctl) */
export function terminalSignCommands(draftId: string): string[] {
  return [`n2sf.ps1 terminal-sign ${draftId}`, `python -m lab.tools.terminal_ctl sign ${draftId}`];
}

function appliedText(r: TerminalRow): string {
  if (r.applied_issue == null && r.applied_profile == null) return "-";
  const fw = r.enforcer === "nft" ? "nftables" : r.enforcer === "sim" ? "모사" : r.enforcer === "none" ? "적용기 없음" : "-";
  const profile = r.applied_profile === "isolate" ? "격리 프로필" : r.applied_profile === "base" ? "기준 프로필" : "-";
  return `발행 ${r.applied_issue ?? "-"} · ${profile} · ${fw}`;
}

function policyText(r: TerminalRow): string {
  const parts = [r.policy_state === "isolated" ? "격리" : "허용"];
  if (r.cert_revoked) parts.push("인증서 폐기");
  if (r.sessions_not_before) parts.push(`세션 종료 ${fmtTime(r.sessions_not_before)}`);
  if (r.policy_draft_id) parts.push(r.policy_draft_id);
  return parts.join(" · ");
}

type Message = { ok: boolean; text: string } | null;

export function TerminalsPage() {
  const state = useApi<TerminalsView>("/v1/terminals");
  const drafts = useApi<TerminalDraftList>("/admin/terminal-drafts", 10000);
  const [selected, setSelected] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const [reason, setReason] = useState("");
  const [rejectReason, setRejectReason] = useState("");
  const [message, setMessage] = useState<Message>(null);
  const [busy, setBusy] = useState(false);

  const post = async (label: string, path: string, body?: unknown) => {
    setBusy(true);
    setMessage(null);
    try {
      const r = await apiPost<{ draft: TerminalDraft }>(path, body);
      setMessage({ ok: true, text: `${label}: ${r.draft.draft_id} ${TDRAFT_STATUS[r.draft.status]?.label ?? r.draft.status}` });
    } catch (e) {
      setMessage({ ok: false, text: `${label}: ${describeError(e)}` });
    } finally {
      setBusy(false);
      drafts.reload();
    }
  };

  const create = (ref: string, action: TerminalAction, origin: "dashboard" | "advisor" = "dashboard") =>
    post(`${ACTION_LABEL[action]} 초안`, `/admin/terminals/${ref}/actions`, {
      action,
      reason,
      origin,
      ...(action === "notice" ? { notice } : {}),
    });

  return (
    <>
      <PageHead
        title="단말"
        lead="단말 에이전트(UEM 모사)의 상태 보고와 core 판단, 서명 단말 정책(격리·해제·세션 종료·공지·인증서 폐기). 허용이 아닌 단말의 요청은 B-DEV 로 막힌다."
        right={<Refresh onClick={state.reload} updatedAt={state.updatedAt} loading={state.loading} />}
      />
      {message ? (
        message.ok ? (
          <div className="banner banner-later" role="status" data-testid="terminal-message">
            <strong>결과</strong>
            <span>{message.text}</span>
          </div>
        ) : (
          <ErrorBanner message={message.text} />
        )
      ) : null}
      <Loadable state={state}>
        {(v) => {
          const row = v.terminals.find((r) => r.terminal_ref === selected) ?? null;
          const advisor = v.policy?.advisor ?? { threshold: 3, window_seconds: 600, codes: ["B-RSK", "D-COV", "B-AUT"] };
          return (
            <>
              <div className="card">
                <h2>서명 정책(terminals)과 단말 정책</h2>
                <KeyValues
                  items={[
                    [
                      "강제",
                      <span className={`badge tone-${v.settings.enforce ? "ok" : "warn"}`} data-testid="terminal-enforce">
                        {v.settings.enforce ? "켬(허용이 아니면 B-DEV)" : "끔(기록만)"}
                      </span>,
                    ],
                    ["heartbeat 시한", `${v.settings.heartbeat_ttl_seconds}초`],
                    ["보고 주기", `${v.settings.report_interval_seconds}초`],
                    ["기준 프로필", <span className="mono">{`${v.settings.profile_id ?? "-"} ${shortRef(v.settings.rules_sha256)}`}</span>],
                    [
                      "상태별",
                      <span data-testid="terminal-counts">
                        {(Object.keys(STATE_LABEL) as TerminalState[]).map((k) => `${STATE_LABEL[k]} ${v.counts[k] ?? 0}`).join(" · ")}
                      </span>,
                    ],
                    [
                      "단말 정책",
                      <span data-testid="terminal-policy">
                        {v.policy
                          ? `발행 ${v.policy.issue}${v.policy.draft_id ? `(${v.policy.draft_id})` : ""} · 격리 ${v.policy.isolated} · 폐기 ${v.policy.revoked} · 만료 ${fmtTime(v.policy.expires_at)}`
                          : "적재 안 됨(모든 단말 허용 항목)"}
                      </span>,
                    ],
                  ]}
                />
              </div>
              <div className="card" data-testid="terminal-suggestions">
                <h2>격리 제안</h2>
                <p className="small">
                  최근 {Math.round(advisor.window_seconds / 60)}분 동안 {advisor.codes.join("·")} 판정이 {advisor.threshold}건 이상인 단말(시작값, 단말 정책
                  advisor 칸에서 바꾼다). 제안은 자동으로 격리하지 않고 초안만 만든다.
                </p>
                {v.suggestions_error ? <ErrorBanner message="core 판정 색인을 읽지 못해 제안을 만들지 못했다" /> : null}
                <DataTable<TerminalSuggestion>
                  rows={v.suggestions ?? []}
                  rowKey={(s) => s.terminal_ref}
                  caption="격리 제안"
                  empty="제안 없음"
                  columns={[
                    { key: "ref", header: "단말 참조값", render: (s) => <span className="mono">{shortRef(s.terminal_ref)}</span> },
                    { key: "n", header: "건수", render: (s) => `${s.count}건(기준 ${s.threshold})` },
                    { key: "at", header: "마지막", render: (s) => fmtTime(s.last_at) },
                    {
                      key: "go",
                      header: "",
                      render: (s) =>
                        s.pending_draft ? (
                          <span className="small">대기 초안 {s.pending_draft}</span>
                        ) : (
                          <button type="button" className="btn" disabled={busy} onClick={() => void create(s.terminal_ref, "isolate", "advisor")}>
                            격리 초안
                          </button>
                        ),
                    },
                  ]}
                />
              </div>
              <div className="card">
                <DataTable<TerminalRow>
                  rows={v.terminals}
                  rowKey={(r) => r.terminal_ref}
                  selectedKey={selected}
                  onRowClick={(r) => setSelected(r.terminal_ref)}
                  rowLabel={(r) => `단말 ${shortRef(r.terminal_ref)}`}
                  caption="단말 상태(허용이 아닌 단말 먼저). 줄을 누르면 고정 동작 초안을 만든다"
                  empty="보고한 단말 없음"
                  columns={[
                    { key: "ref", header: "단말 참조값", render: (r) => <span className="mono">{shortRef(r.terminal_ref)}</span> },
                    {
                      key: "state",
                      header: "상태",
                      render: (r) => (
                        <span className={`badge tone-${STATE_TONE[r.state] ?? "bad"}`} data-testid={`terminal-state-${r.terminal_ref.slice(0, 12)}`}>
                          {stateText(r)}
                        </span>
                      ),
                    },
                    { key: "policy", header: "단말 정책", render: (r) => <span className="small">{policyText(r)}</span> },
                    { key: "applied", header: "에이전트 적용", render: (r) => <span className="small">{appliedText(r)}</span> },
                    {
                      key: "last",
                      header: "마지막 보고",
                      render: (r) => (r.seq == null ? "보고 없음" : `${fmtTime(r.received_at)} (${Math.round(r.age_seconds ?? 0)}초 전)`),
                    },
                    { key: "rules", header: "규칙 해시", render: (r) => (r.seq == null ? "-" : r.rules_match ? "일치" : "불일치") },
                    { key: "self", header: "자체 점검", render: (r) => r.self_check ?? "-" },
                    {
                      key: "agent",
                      header: "에이전트",
                      render: (r) => <span className="small">{r.seq == null ? "-" : `${r.collector} ${r.agent_version} · 보고 ${r.seq}`}</span>,
                    },
                    { key: "os", header: "운영체제", render: (r) => <span className="small">{r.os ?? "-"}</span> },
                  ]}
                />
                <p className="small">{v.note}</p>
              </div>
              {row ? (
                <div className="card" data-testid="terminal-actions">
                  <h2>
                    단말 <span className="mono">{shortRef(row.terminal_ref)}</span> 고정 동작 초안
                  </h2>
                  <p className="small">
                    초안은 작성자와 다른 관리자가 승인해야 하고(GOV-POL-01), 관리 PC 도구가 승인서를 확인한 뒤에만 단말 정책을 서명·배포한다. 격리하면 그 단말은
                    에이전트 수신(관리 보고)만 남고 core 요청은 B-DEV 로 막힌다.
                    {row.pending_draft ? ` 이 단말에는 승인 대기 초안 ${row.pending_draft} 가 있다.` : ""}
                  </p>
                  <div className="row">
                    <label className="field">
                      사유
                      <input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={200} />
                    </label>
                    <label className="field">
                      공지 문구(공지일 때)
                      <input value={notice} onChange={(e) => setNotice(e.target.value)} maxLength={200} />
                    </label>
                  </div>
                  <div className="row">
                    {allowedActions(row).map((a) => (
                      <button
                        key={a}
                        type="button"
                        className={`btn${a === "isolate" ? " btn-primary" : ""}`}
                        disabled={busy || Boolean(row.pending_draft) || (a === "notice" && !notice.trim())}
                        onClick={() => void create(row.terminal_ref, a)}
                      >
                        {ACTION_LABEL[a]}
                      </button>
                    ))}
                  </div>
                </div>
              ) : null}
            </>
          );
        }}
      </Loadable>
      <div className="card" data-testid="terminal-drafts">
        <div className="row" style={{ justifyContent: "space-between" }}>
          <h2>단말 초안 · 2인 승인</h2>
          <Refresh onClick={drafts.reload} updatedAt={drafts.updatedAt} loading={drafts.loading} />
        </div>
        <Loadable state={drafts}>
          {(l) => (
            <DataTable<TerminalDraft>
              rows={l.drafts}
              rowKey={(d) => d.draft_id}
              caption="단말 초안(최근 것 먼저)"
              empty="초안 없음"
              columns={[
                { key: "id", header: "초안", render: (d) => <strong className="mono">{d.draft_id}</strong> },
                {
                  key: "s",
                  header: "상태",
                  render: (d) => (
                    <span className={`badge tone-${TDRAFT_STATUS[d.status]?.tone ?? "idle"}`}>{TDRAFT_STATUS[d.status]?.label ?? d.status}</span>
                  ),
                },
                { key: "a", header: "동작", render: (d) => `${ACTION_LABEL[d.action] ?? d.action}${d.notice ? ` "${d.notice}"` : ""}` },
                { key: "t", header: "단말 참조값", render: (d) => <span className="mono small">{shortRef(d.terminal_ref)}</span> },
                { key: "b", header: "바탕 발행", render: (d) => (d.deployed_issue ? `${d.base_issue} → ${d.deployed_issue}` : String(d.base_issue)) },
                { key: "w", header: "작성자·승인자", render: (d) => <span className="mono small">{`${d.author_ref} / ${d.approver_ref ?? "-"}`}</span> },
                {
                  key: "go",
                  header: "",
                  render: (d) =>
                    d.status === "pending" ? (
                      <span className="row">
                        <button
                          type="button"
                          className="btn btn-primary"
                          disabled={busy}
                          onClick={() => void post(`${d.draft_id} 승인`, `/admin/terminal-drafts/${d.draft_id}/approve`)}
                        >
                          승인
                        </button>
                        <button
                          type="button"
                          className="btn"
                          disabled={busy}
                          onClick={() => void post(`${d.draft_id} 거절`, `/admin/terminal-drafts/${d.draft_id}/reject`, { reason: rejectReason })}
                        >
                          거절
                        </button>
                      </span>
                    ) : d.status === "approved" ? (
                      <span className="small" data-testid={`terminal-sign-${d.draft_id}`}>
                        관리 PC 에서{" "}
                        {terminalSignCommands(d.draft_id).map((c, i) => (
                          <span key={c}>
                            {i ? " 또는 " : ""}
                            <code className="mono">{c}</code>
                          </span>
                        ))}
                      </span>
                    ) : null,
                },
              ]}
            />
          )}
        </Loadable>
        <label className="field">
          거절 사유
          <input value={rejectReason} onChange={(e) => setRejectReason(e.target.value)} maxLength={200} />
        </label>
      </div>
    </>
  );
}
