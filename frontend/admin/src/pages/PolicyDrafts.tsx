// 정책 초안 카드(FR-OPS-03, GOV-POL-01): 초안 목록·차이 보기·승인·거절, 초안 편집기(JSON).
// 대시보드는 초안 작성·차이 보기·2인 승인(작성자 ≠ 승인자)까지만 한다. 서명·배포는 관리 PC 도구가 승인된 초안만 받아 한다(결정 4).
// 그래서 이 화면에는 서명 단추가 없고, 승인된 초안 옆에 관리 PC 에서 칠 명령을 보인다.
import { useState } from "react";
import { ErrorBanner } from "../../../shared/components/Banner";
import { DataTable } from "../../../shared/components/DataTable";
import { Loadable, Refresh } from "../../../shared/components/Status";
import { apiGet, apiPost, describeError } from "../../../shared/api";
import { fmtTime, shortRef } from "../../../shared/format";
import type { PolicyDraft, PolicyDraftDetail, PolicyDraftList, PolicyDraftTemplate } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";

export const DRAFT_STATUS: Record<PolicyDraft["status"], { tone: string; label: string }> = {
  pending: { tone: "warn", label: "승인 대기" },
  approved: { tone: "info", label: "승인됨(서명 대기)" },
  deployed: { tone: "ok", label: "배포됨" },
  superseded: { tone: "idle", label: "지난 판" },
  rejected: { tone: "idle", label: "거절" },
  expired: { tone: "idle", label: "승인 만료" },
  load_rejected: { tone: "bad", label: "적재 거부" },
  corrupt: { tone: "bad", label: "파일 손상" },
};

const ORIGIN: Record<PolicyDraft["origin"], string> = { dashboard: "대시보드", tool: "관리 PC 도구", proposal: "경로 관제 제안" };
const CHANGE: Record<PolicyDraft["changes"][number]["change"], string> = { added: "추가", removed: "삭제", changed: "변경" };

export function DraftStatus({ status }: { status: PolicyDraft["status"] }) {
  const s = DRAFT_STATUS[status] ?? { tone: "idle", label: status };
  return <span className={`badge tone-${s.tone}`}>{s.label}</span>;
}

/** 승인된 초안을 관리 PC 에서 서명·배포하는 명령(실제 VM: n2sf.ps1, 실습: lab.tools.policy). */
export function signCommands(draftId: string): string[] {
  return [`n2sf.ps1 policy-sign ${draftId}`, `python -m lab.tools.policy sign ${draftId}`];
}

type Message = { ok: boolean; text: string } | null;

export function PolicyDrafts({ onChanged }: { onChanged?: () => void }) {
  const list = useApi<PolicyDraftList>("/admin/policy/drafts", 10000);
  const [selected, setSelected] = useState<string | null>(null);
  const detail = useApi<PolicyDraftDetail>(selected ? `/admin/policy/drafts/${selected}` : null);
  const [message, setMessage] = useState<Message>(null);
  const [busy, setBusy] = useState(false);
  const [rejectReason, setRejectReason] = useState("");
  const [editor, setEditor] = useState<string>("");
  const [reason, setReason] = useState("");

  const done = () => {
    list.reload();
    detail.reload();
    onChanged?.();
  };

  const act = async (label: string, path: string, body?: unknown) => {
    setBusy(true);
    setMessage(null);
    try {
      const r = await apiPost<{ draft: PolicyDraft }>(path, body);
      setMessage({ ok: true, text: `${label}: ${r.draft.draft_id} ${DRAFT_STATUS[r.draft.status]?.label ?? r.draft.status}` });
      setSelected(r.draft.draft_id);
    } catch (e) {
      setMessage({ ok: false, text: `${label}: ${describeError(e)}` });
    } finally {
      setBusy(false);
      done();
    }
  };

  const loadTemplate = async () => {
    setMessage(null);
    try {
      const t = await apiGet<PolicyDraftTemplate>("/admin/policy/draft-template");
      setEditor(JSON.stringify(t.proposed, null, 2));
    } catch (e) {
      setMessage({ ok: false, text: `초안 틀 읽기: ${describeError(e)}` });
    }
  };

  const submit = () => {
    let proposed: unknown;
    try {
      proposed = JSON.parse(editor);
    } catch {
      setMessage({ ok: false, text: "초안 내용이 JSON 이 아니다" });
      return;
    }
    void act("초안 만들기", "/admin/policy/drafts", { proposed, reason, origin: "dashboard" });
  };

  const d = detail.data?.draft ?? null;
  return (
    <div className="card">
      <div className="row" style={{ justifyContent: "space-between" }}>
        <h2>정책 초안 · 2인 승인</h2>
        <Refresh onClick={list.reload} updatedAt={list.updatedAt} loading={list.loading} />
      </div>
      <p className="small">
        초안은 작성한 관리자와 다른 관리자가 승인해야 한다(GOV-POL-01). 승인하면 control 이 승인서(POL-APPROVE-01)를 서명하고, 관리 PC 도구가 그 승인서를
        확인한 뒤에만 정책 서명 키로 묶음을 서명·배포한다. 서명 키는 이 화면과 컨테이너 어디에도 없다.
      </p>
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
      <Loadable state={list}>
        {(l) => (
          <DataTable<PolicyDraft>
            caption={`지금 적재된 판: ${l.base.policy_version} (발행 번호 ${l.base.issue}) · 승인서 유효 ${Math.round(l.approval_ttl_seconds / 3600)}시간`}
            rows={l.drafts}
            rowKey={(x) => x.draft_id}
            selectedKey={selected}
            onRowClick={(x) => setSelected(x.draft_id)}
            rowLabel={(x) => `초안 ${x.draft_id}`}
            empty="초안 없음"
            columns={[
              { key: "id", header: "초안", render: (x) => <strong className="mono">{x.draft_id}</strong> },
              { key: "s", header: "상태", render: (x) => <DraftStatus status={x.status} /> },
              { key: "pv", header: "정책 판", render: (x) => <span className="mono small">{x.policy_version}</span> },
              { key: "o", header: "출처", render: (x) => ORIGIN[x.origin] ?? x.origin },
              { key: "n", header: "변경", render: (x) => `${x.changes_total}건` },
              { key: "a", header: "작성자 참조값", render: (x) => <span className="mono small">{x.author_ref}</span> },
              { key: "b", header: "승인자 참조값", render: (x) => <span className="mono small">{x.approver_ref ?? "-"}</span> },
              { key: "t", header: "작성", render: (x) => <span className="small">{fmtTime(x.created_at)}</span> },
            ]}
          />
        )}
      </Loadable>
      {selected && d ? (
        <div className="card" data-testid="draft-detail">
          <h2>
            초안 {d.draft_id} <DraftStatus status={d.status} />
          </h2>
          <p className="small">
            바탕 판 {d.base_policy_version}(발행 번호 {d.base_issue}) → <span className="mono">{d.policy_version}</span> · 사유: {d.reason || "-"}
            {d.proposal_id ? ` · 경로 관제 제안 #${d.proposal_id}` : ""}
          </p>
          <DataTable
            caption={
              d.changes_total > d.changes.length
                ? `차이 ${d.changes_total}건 중 앞 ${d.changes.length}건(상한을 넘어 승인할 수 없다. 초안을 나눠 낸다)`
                : `차이 ${d.changes_total}건`
            }
            rows={d.changes}
            rowKey={(c) => `${c.change}-${c.path}`}
            empty="바뀐 칸 없음"
            columns={[
              { key: "p", header: "칸", render: (c) => <span className="mono small">{c.path}</span> },
              { key: "c", header: "변경", render: (c) => CHANGE[c.change] ?? c.change },
              { key: "b", header: "이전", render: (c) => <span className="mono small">{c.before ?? "-"}</span> },
              { key: "a", header: "초안", render: (c) => <span className="mono small">{c.after ?? "-"}</span> },
            ]}
          />
          {d.status === "pending" ? (
            <div className="row">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy || d.changes_total > d.changes.length}
                onClick={() => void act(`${d.draft_id} 승인`, `/admin/policy/drafts/${d.draft_id}/approve`)}
              >
                승인(작성자와 다른 관리자)
              </button>
              <label className="field">
                거절 사유
                <input value={rejectReason} onChange={(e) => setRejectReason(e.target.value)} maxLength={200} />
              </label>
              <button type="button" className="btn" disabled={busy} onClick={() => void act(`${d.draft_id} 거절`, `/admin/policy/drafts/${d.draft_id}/reject`, { reason: rejectReason })}>
                거절
              </button>
            </div>
          ) : null}
          {d.status === "approved" ? (
            <div className="banner banner-later" role="note" data-testid="sign-on-pc">
              <strong>관리 PC 에서 서명·배포</strong>
              <span>
                승인서 {shortRef(d.draft_hash ?? null, 12)} · 만료 {fmtTime(d.expires_at ?? null)}. 관리 PC 에서{" "}
                {signCommands(d.draft_id).map((c, i) => (
                  <span key={c}>
                    {i ? " 또는 " : ""}
                    <code className="mono">{c}</code>
                  </span>
                ))}
              </span>
            </div>
          ) : null}
          {d.status === "deployed" || d.status === "superseded" ? (
            <p className="small">적재한 발행 번호 {d.deployed_issue ?? "-"} · {fmtTime(d.loaded_at ?? null)}</p>
          ) : null}
        </div>
      ) : null}
      <details>
        <summary>새 초안 작성(JSON 편집기)</summary>
        <p className="small">
          지금 적재된 판의 초안 틀에서 시작한다. 내용을 바꾸면 policy_version 도 바꾼다. 새 승인 노드·모델은 provenance.source(출처)만 적고 등록자·승인자는
          비워 둔다(control 이 작성자·승인자 참조값과 초안 번호로 채운다, GOV-REF-01).
        </p>
        <div className="row">
          <button type="button" className="btn" onClick={() => void loadTemplate()}>
            초안 틀 불러오기
          </button>
          <label className="field">
            사유
            <input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={200} />
          </label>
          <button type="button" className="btn btn-primary" disabled={busy || !editor.trim()} onClick={submit}>
            초안 만들기
          </button>
        </div>
        <textarea
          aria-label="초안 내용(JSON)"
          value={editor}
          onChange={(e) => setEditor(e.target.value)}
          spellCheck={false}
          style={{ width: "100%", minHeight: 240, fontFamily: "var(--font-mono)", fontSize: "var(--text-xs)" }}
        />
      </details>
    </div>
  );
}
