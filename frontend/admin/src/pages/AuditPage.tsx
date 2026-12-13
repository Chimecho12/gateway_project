// 조작 기록(FR-LOG-08, GOV-PRV-02). control 이 추가 전용 HMAC 사슬에 남긴 관리 조작(정지·재개 요청·승인·거절, 정책 판 적재)과
// 조회(판정 기록 조회·열람, 요청 추적, 증적 내보내기, 이 화면 열람), 권한 없는 요청을 최근 것부터 보인다.
// 행위자는 HMAC 참조값만 있다. 사슬 검증 결과를 함께 보인다. 이 화면을 여는 것도 기록에 남으므로 자동으로 다시 읽지 않는다.
import { useState } from "react";
import { DataTable } from "../../../shared/components/DataTable";
import { PageHead } from "../../../shared/components/Shell";
import { KeyValues, Loadable, Refresh } from "../../../shared/components/Status";
import { fmtTime, shortRef } from "../../../shared/format";
import type { AdminAuditRow, AuditView } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";

const KIND_LABEL: Record<string, string> = {
  suspend: "목적지 정지",
  request_resume: "재개 요청",
  approve: "재개 승인",
  approve_rejected: "승인 거부(GOV-POL-01)",
  reject: "재개 거절",
  policy_loaded: "정책 판 적재",
  policy_rejected: "정책 묶음 거부(이전 판 유지)",
  policy_draft: "정책 초안 작성",
  policy_draft_approve: "정책 초안 승인",
  policy_draft_approve_rejected: "정책 초안 승인 거부(GOV-POL-01)",
  policy_draft_reject: "정책 초안 거절",
  verdict_query: "판정 기록 조회",
  verdict_read: "판정 기록 열람",
  trace_read: "요청 추적 열람",
  evidence_export: "증적 내보내기",
  audit_view: "조작 기록 열람",
  terminal_view: "단말 상태 열람",
  terminal_draft: "단말 초안 작성",
  terminal_draft_approve: "단말 초안 승인",
  terminal_draft_approve_rejected: "단말 초안 승인 거부(GOV-POL-01)",
  terminal_draft_reject: "단말 초안 거절",
  terminal_policy_loaded: "단말 정책 판 적재",
  access_denied: "권한 없는 요청",
};
const SKIP = new Set(["trail_version", "seq", "ts", "kind", "kid", "prev", "mac", "actor_ref", "policy_version"]);

export function rowDetail(r: AdminAuditRow): string {
  return Object.entries(r)
    .filter(([k, v]) => !SKIP.has(k) && v !== null && v !== undefined)
    .map(([k, v]) => {
      if (k === "proposal" && v && typeof v === "object") {
        const p = v as { proposal_id?: unknown; dest_id?: unknown; status?: unknown };
        return `proposal ${String(p.proposal_id)} ${String(p.dest_id)} ${String(p.status)}`;
      }
      const text = typeof v === "object" ? JSON.stringify(v) : String(v);
      return `${k} ${/^[0-9a-f]{64}$/.test(text) ? shortRef(text) : text}`;
    })
    .join(" · ");
}

export function AuditPage() {
  const [kind, setKind] = useState("");
  const state = useApi<AuditView>(`/v1/audit?limit=200${kind ? `&kind=${kind}` : ""}`);
  return (
    <>
      <PageHead
        title="조작 기록"
        lead="관리 조작과 판정 기록 조회·내보내기를 추가 전용 사슬(HMAC)로 남긴 기록이다. 행위자는 참조값만 보인다."
        right={<Refresh onClick={state.reload} updatedAt={state.updatedAt} loading={state.loading} />}
      />
      <div className="card row">
        <label>
          종류{" "}
          <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="종류">
            <option value="">전체</option>
            {Object.entries(KIND_LABEL).map(([k, label]) => (
              <option key={k} value={k}>
                {label}
              </option>
            ))}
          </select>
        </label>
      </div>
      <Loadable state={state}>
        {(v) => (
          <>
            <div className="card">
              <h2>사슬</h2>
              <KeyValues
                items={[
                  [
                    "검증",
                    <span className={`badge tone-${v.trail.verify.ok ? "ok" : "bad"}`} data-testid="trail-verify">
                      {v.trail.verify.ok ? "이상 없음" : `깨짐: ${v.trail.verify.reason ?? "-"}`}
                    </span>,
                  ],
                  ["행 수", `${v.trail.rows}${v.trail.legacy_rows ? ` (옛 판 평문 ${v.trail.legacy_rows})` : ""}`],
                  ["기록 키", <span className="mono">{v.trail.kid}</span>],
                  ["마지막 MAC", <span className="mono">{shortRef(v.trail.head, 16)}</span>],
                ]}
              />
            </div>
            <div className="card">
              <DataTable<AdminAuditRow>
                rows={v.rows}
                rowKey={(r) => String(r.seq)}
                caption="조작·조회 기록(최근 것부터)"
                empty="기록 없음"
                columns={[
                  { key: "seq", header: "순번", render: (r) => r.seq },
                  { key: "ts", header: "시각", render: (r) => fmtTime(r.ts) },
                  { key: "kind", header: "종류", render: (r) => KIND_LABEL[r.kind] ?? r.kind },
                  { key: "actor", header: "행위자 참조값", render: (r) => <span className="mono">{r.actor_ref ?? "-"}</span> },
                  { key: "pv", header: "정책 판", render: (r) => <span className="mono small">{r.policy_version ?? "-"}</span> },
                  { key: "detail", header: "내용", render: (r) => <span className="small">{rowDetail(r)}</span> },
                ]}
              />
            </div>
          </>
        )}
      </Loadable>
    </>
  );
}
