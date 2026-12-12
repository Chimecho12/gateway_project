// 위험·통제 패널(IF-UI-03): 규칙 상태, 자동 동작(닫는 방향), 제안 통제, 재개 요청·승인 버튼, 정책 변경 이력.
// 승인은 control 의 승인 API 를 부른다. 작성자와 승인자가 같으면 control 이 GOV-POL-01 로 거부한다.
// 정책 변경 제안(FR-PTH-11: PC03 핀 갱신, PC05 릴레이 전환, PC07 목적지 보류)은 자동으로 적용하지 않는다. '초안으로 불러오기' 는
// control 정책 초안(작성자)만 만들고, 다른 관리자의 승인과 관리 PC 서명을 거쳐야 운영 중 판이 된다(GOV-POL-03, 결정 4).
import { useState } from "react";
import { useToken } from "../../../shared/auth";
import { ErrorBanner } from "../../../shared/components/Banner";
import { CodeBadge } from "../../../shared/components/CodeBadge";
import { DataTable } from "../../../shared/components/DataTable";
import { PageHead } from "../../../shared/components/Shell";
import { Loadable, Refresh } from "../../../shared/components/Status";
import { apiPost, describeError } from "../../../shared/api";
import { CLAIMS } from "../../../shared/claims";
import { fmtTime, shortRef } from "../../../shared/format";
import type { ActionsView, ApprovalProposal, ApprovalsView, ControlProposal, RuleRow, RulesView } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";

const RULE_STATE: Record<string, { tone: string; label: string }> = {
  idle: { tone: "ok", label: "대기" },
  triggered: { tone: "bad", label: "발화" },
  not_implemented: { tone: "idle", label: "미구현" },
};
const KIND: Record<string, string> = {
  block: "차단",
  suspend_destination: "목적지 정지",
  stop_all_sending: "전체 송신 중지",
  resume_destination: "목적지 재개",
  switch_relay: "릴레이 전환",
  update_pin: "핀 갱신",
  hold_destination: "목적지 보류",
};
/** control 정책 초안으로 불러올 수 있는 제안(정책 묶음을 바꾸는 것) */
export const DRAFTABLE: ReadonlySet<ControlProposal["kind"]> = new Set(["update_pin", "switch_relay", "hold_destination"]);

/** 제안의 근거 값(공개 값·라벨·건수만). */
export function proposalDetail(p: ControlProposal): string {
  const d = p.detail as Record<string, unknown> | null | undefined;
  if (!d) return "-";
  if (p.kind === "update_pin" && typeof d.config_sha256 === "string") return `key_id ${String(d.key_id)} · ${shortRef(d.config_sha256, 12)}`;
  if (p.kind === "switch_relay") return `${String(d.from_relay)} → ${String(d.to_relay)}(운영 주체 ${String(d.to_operator)})`;
  if (p.kind === "hold_destination") {
    const ratio = typeof d.ratio === "number" ? `${Math.round(d.ratio * 100)}%` : "-";
    return `최근 ${String(d.window_s)}초 반입 ${String(d.samples)}건 중 증거 위반 ${String(d.violations)}건(${ratio})`;
  }
  return "-";
}
const HISTORY_KIND: Record<string, string> = {
  suspend: "정지(수동)",
  request_resume: "재개 요청",
  approve: "승인",
  approve_rejected: "승인 거부(GOV-POL-01)",
  reject: "거절",
};

export interface HistoryRow {
  key: string;
  ts: number;
  what: string;
  dest: string;
  detail: string;
}

/** 자동 동작(pathmon)과 승인 이력(control)을 시각 순으로 합친다. */
export function mergeHistory(actions: ActionsView | null, approvals: ApprovalsView | null): HistoryRow[] {
  const out: HistoryRow[] = [];
  for (const a of actions?.auto_actions ?? []) {
    const actor = a.applied_by ? ` · 적용 주체 ${a.applied_by}` : "";
    out.push({ key: `a${a.action_id}`, ts: a.ts, what: `자동 ${KIND[a.kind] ?? a.kind}(${a.rule_id})`, dest: a.dest_id ?? "-", detail: `${a.reason_code} · ${a.result}${actor} · ${a.policy_version ?? "-"}` });
  }
  for (const h of approvals?.history ?? []) {
    const p = h.proposal;
    out.push({
      key: `h${h.seq}`,
      ts: h.ts,
      what: HISTORY_KIND[h.kind] ?? h.kind,
      dest: p?.dest_id ?? h.dest_id ?? "-",
      detail: [h.proposal_id ?? p?.proposal_id ? `요청 #${h.proposal_id ?? p?.proposal_id}` : "", p?.signature_key_id ? `서명 ${p.signature_key_id}` : "", h.reason ?? ""].filter(Boolean).join(" · "),
    });
  }
  return out.sort((x, y) => y.ts - x.ts);
}

export function RiskPage() {
  const token = useToken();
  const rules = useApi<RulesView>("/v1/pathmon/rules", 3000);
  const actions = useApi<ActionsView>("/v1/pathmon/actions", 3000);
  const approvals = useApi<ApprovalsView>(token ? "/v1/approvals" : null, 3000);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [reason, setReason] = useState("노드 정상화 확인");
  const [draftReason, setDraftReason] = useState("경로 관제 제안 검토");

  const act = async (label: string, path: string, body?: unknown) => {
    setBusy(true);
    setMessage(null);
    try {
      await apiPost(path, body);
      setMessage({ ok: true, text: `${label}: 완료` });
    } catch (e) {
      setMessage({ ok: false, text: `${label}: ${describeError(e)}` });
    } finally {
      setBusy(false);
      approvals.reload();
      rules.reload();
      actions.reload();
    }
  };

  const suspended = Object.entries(rules.data?.destinations ?? {}).filter(([, s]) => s === "suspended");
  const pending = (approvals.data?.proposals ?? []).filter((p) => p.status === "pending");

  return (
    <>
      <PageHead title="위험·통제" lead={CLAIMS.controlScope} right={<Refresh onClick={rules.reload} updatedAt={rules.updatedAt} loading={rules.loading} />} />
      {message ? (
        message.ok ? (
          <div className="banner banner-later" role="status">
            <strong>결과</strong>
            <span>{message.text}</span>
          </div>
        ) : (
          <ErrorBanner message={message.text} />
        )
      ) : null}
      <div className="card">
        <h2>재개 승인</h2>
        {!token ? (
          <p className="small muted">재개 요청·승인은 관리망 control 에서 연 화면에서 관리자 토큰으로 한다(이 화면은 경계 VM 내부 읽기 전용).</p>
        ) : (
          <>
            <p className="small">
              정지는 자동(닫는 방향)이고 재개는 사람이 한다. 재개 요청을 쓴 계정과 다른 관리자가 승인해야 하며, 승인하면 control 이 정책 서명 키로 상태를 서명해 기록한다(GOV-POL-01·03).
            </p>
            {suspended.length ? (
              <div className="row">
                <label className="field">
                  재개 사유
                  <input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={120} />
                </label>
                {suspended.map(([dest]) => (
                  <button key={dest} type="button" className="btn" disabled={busy} onClick={() => void act(`${dest} 재개 요청`, `/v1/destinations/${encodeURIComponent(dest)}/resume`, { reason })}>
                    {dest} 재개 요청 작성
                  </button>
                ))}
              </div>
            ) : (
              <p className="small muted">정지된 목적지 없음</p>
            )}
            <Loadable state={approvals}>
              {() => (
                <DataTable<ApprovalProposal>
                  caption="승인 대기"
                  rows={pending}
                  rowKey={(p) => String(p.proposal_id)}
                  empty="승인 대기 중인 재개 요청 없음"
                  columns={[
                    { key: "id", header: "요청", render: (p) => `#${p.proposal_id}` },
                    { key: "d", header: "목적지", render: (p) => p.dest_id },
                    { key: "r", header: "사유", render: (p) => p.reason || "-" },
                    { key: "a", header: "작성자 참조값", render: (p) => <span className="mono">{p.author_ref}</span> },
                    { key: "pv", header: "정책 판", render: (p) => <span className="mono small">{p.policy_version}</span> },
                    {
                      key: "b",
                      header: "처리",
                      render: (p) => (
                        <span className="row">
                          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void act(`#${p.proposal_id} 승인`, `/v1/approvals/${p.proposal_id}/approve`)}>
                            승인
                          </button>
                          <button type="button" className="btn" disabled={busy} onClick={() => void act(`#${p.proposal_id} 거절`, `/v1/approvals/${p.proposal_id}/reject`)}>
                            거절
                          </button>
                        </span>
                      ),
                    },
                  ]}
                />
              )}
            </Loadable>
          </>
        )}
      </div>
      <div className="card">
        <h2>위험 규칙</h2>
        <Loadable state={rules}>
          {(r) => (
            <DataTable<RuleRow>
              rows={r.rules}
              rowKey={(x) => x.rule_id}
              columns={[
                { key: "id", header: "규칙", render: (x) => <strong>{x.rule_id}</strong> },
                { key: "n", header: "이름", render: (x) => x.name },
                { key: "t", header: "조건", render: (x) => <span className="small">{x.trigger}</span> },
                { key: "a", header: "동작", render: (x) => <span className="small">{x.action}</span> },
                { key: "s", header: "상태", render: (x) => <span className={`badge tone-${RULE_STATE[x.state]?.tone ?? "idle"}`}>{RULE_STATE[x.state]?.label ?? x.state}</span> },
                { key: "h", header: "발화", render: (x) => x.hits },
                { key: "c", header: "마지막 코드", render: (x) => (x.last_code ? <CodeBadge code={x.last_code} /> : "-") },
                { key: "d", header: "목적지", render: (x) => x.last_dest_id ?? "-" },
                { key: "pv", header: "정책 판", render: (x) => <span className="small mono">{x.last_policy_version ?? "-"}</span> },
              ]}
            />
          )}
        </Loadable>
      </div>
      <div className="grid-2">
        <div className="card">
          <h2>제안 통제(여는 방향·정책 변경, 자동 적용 없음)</h2>
          <p className="small">
            제안은 적용되지 않는다. 정책 묶음을 바꾸는 제안(핀 갱신·릴레이 전환·목적지 보류)은 &lsquo;초안으로 불러오기&rsquo; 로 control 정책 초안만 만들고, 다른 관리자가
            관리 대시보드에서 승인한 뒤 관리 PC 가 서명해야 운영 중 판이 된다(GOV-POL-03).
          </p>
          {token ? (
            <label className="field">
              초안 사유
              <input value={draftReason} onChange={(e) => setDraftReason(e.target.value)} maxLength={120} />
            </label>
          ) : null}
          <Loadable state={actions}>
            {(a) => (
              <DataTable
                rows={[...a.proposals].reverse()}
                rowKey={(p) => String(p.proposal_id)}
                empty="제안 없음"
                columns={[
                  { key: "t", header: "시각", render: (p) => fmtTime(p.ts) },
                  { key: "k", header: "제안", render: (p) => `${KIND[p.kind] ?? p.kind}(${p.rule_id})` },
                  { key: "d", header: "목적지", render: (p) => p.dest_id ?? "-" },
                  { key: "c", header: "사유", render: (p) => (p.reason_code ? <CodeBadge code={p.reason_code} /> : "-") },
                  { key: "v", header: "근거 값", render: (p) => <span className="small mono">{proposalDetail(p)}</span> },
                  { key: "r", header: "필요", render: (p) => <span className="small">{p.requires}</span> },
                  {
                    key: "s",
                    header: "상태",
                    render: (p) =>
                      p.applied ? (
                        <span className="badge tone-ok" title={p.applied_in ?? undefined}>
                          반영됨{p.applied_in ? `(${p.applied_in})` : ""}
                        </span>
                      ) : (
                        <span className="badge tone-warn">대기</span>
                      ),
                  },
                  {
                    key: "b",
                    header: "처리",
                    render: (p) =>
                      token && !p.applied && DRAFTABLE.has(p.kind) ? (
                        <button
                          type="button"
                          className="btn"
                          disabled={busy}
                          onClick={() => void act(`제안 #${p.proposal_id} 초안`, "/admin/policy/drafts", { from_proposal: p.proposal_id, reason: draftReason })}
                        >
                          초안으로 불러오기
                        </button>
                      ) : (
                        "-"
                      ),
                  },
                ]}
              />
            )}
          </Loadable>
        </div>
        <div className="card">
          <h2>정책 변경 이력</h2>
          <DataTable<HistoryRow>
            rows={mergeHistory(actions.data, approvals.data).slice(0, 40)}
            rowKey={(h) => h.key}
            empty="이력 없음"
            columns={[
              { key: "t", header: "시각", render: (h) => fmtTime(h.ts) },
              { key: "w", header: "변경", render: (h) => h.what },
              { key: "d", header: "목적지", render: (h) => h.dest },
              { key: "x", header: "내용", render: (h) => <span className="small">{h.detail}</span> },
            ]}
          />
          {!token ? <p className="small muted">승인 이력은 control 에서 연 화면에서만 보인다.</p> : null}
        </div>
      </div>
    </>
  );
}
