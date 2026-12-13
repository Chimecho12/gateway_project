// 사후 표본 감사(DeepProve, FR-DPD-04·05, NFR-DPS-02·04). 감사자 역할(n2sf-auditor) 토큰으로만 열린다(그 밖의 토큰은 control 이 403 으로 거부).
// 표본 상태(선정·내보냄·결과·만료·삭제), 등록부(모델별 용량·상태·검증 키 해시), 기준선과 최근 n건 집계, 감사 대장, 정지 제안을 보인다.
// 원문·모델 입력·토큰 열·request_id 원값은 오지 않는다(참조값·해시·수치만). 제안 결정(수락·거절)은 관리자 역할이 한다.
import { useState } from "react";
import { ErrorBanner } from "../../../shared/components/Banner";
import { AuditCodeBadge, DP_TRANSITION_CONDITIONS, TRUST_MODE_TEXT } from "../../../shared/components/CodeBadge";
import { DataTable } from "../../../shared/components/DataTable";
import { PageHead } from "../../../shared/components/Shell";
import { Loadable, Refresh } from "../../../shared/components/Status";
import { apiPost, describeError } from "../../../shared/api";
import { fmtTime, shortRef } from "../../../shared/format";
import type { DpBaselineRow, DpLedgerRow, DpProposalRow, DpRegistryRow, DpSampleRow, DpView } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";

export const SAMPLE_STATE: Record<string, string> = {
  sampled: "보관(내보내기 대기)",
  exported: "내보냄(결과 대기)",
  resulted: "결과 반입",
  expired: "기한 초과",
  bind_failed: "결속 실패",
  purged: "삭제",
};
export const PROPOSAL_LABEL: Record<string, string> = {
  suspend_destination: "목적지 정지 제안",
  check_prover: "증명자 점검 제안",
  check_node: "노드 점검 제안",
};

export function proposalText(p: DpProposalRow): string {
  const base = `${PROPOSAL_LABEL[p.proposal] ?? p.proposal} · ${p.dest_id ?? "-"} · ${p.code ?? p.reason ?? "-"}`;
  if (!p.decision) return `${base} · 결정 대기`;
  return `${base} · ${p.decision === "accept" ? "수락" : "거절"}`;
}

type Message = { ok: boolean; text: string } | null;

export function DpAuditPage() {
  const samples = useApi<DpView<DpSampleRow>>("/admin/dp-audit/samples");
  const registry = useApi<DpView<DpRegistryRow>>("/admin/dp-audit/registry");
  const baseline = useApi<DpView<DpBaselineRow>>("/admin/dp-audit/baseline");
  const ledger = useApi<DpView<DpLedgerRow>>("/admin/dp-audit/ledger");
  const proposals = useApi<DpView<DpProposalRow>>("/admin/dp-audit/proposals");
  const [reason, setReason] = useState("");
  const [message, setMessage] = useState<Message>(null);
  const [busy, setBusy] = useState(false);

  const decide = async (p: DpProposalRow, decision: "accept" | "reject") => {
    setBusy(true);
    setMessage(null);
    try {
      await apiPost(`/admin/dp-audit/proposals/${p.proposal_id}/decide`, { decision, reason });
      setMessage({ ok: true, text: `${p.proposal_id}: ${decision === "accept" ? "수락" : "거절"}` });
    } catch (e) {
      setMessage({ ok: false, text: `${p.proposal_id}: ${describeError(e)}` });
    } finally {
      setBusy(false);
      proposals.reload();
    }
  };

  const reloadAll = () => [samples, registry, baseline, ledger, proposals].forEach((s) => s.reload());
  return (
    <>
      <PageHead
        title="사후 감사"
        lead="응답을 보낸 뒤 고른 표본을 팀 PC 에서 DeepProve 로 증명·검증한 결과(A-*)와 최근 n건 집계(G-*). 실시간 판정과 따로이며, 정지는 제안만 한다."
        right={<Refresh onClick={reloadAll} updatedAt={samples.updatedAt} loading={samples.loading} />}
      />
      {message ? (
        message.ok ? (
          <div className="banner banner-later" role="status" data-testid="dp-message">
            <strong>결과</strong>
            <span>{message.text}</span>
          </div>
        ) : (
          <ErrorBanner message={message.text} />
        )
      ) : null}
      <div className="card" data-testid="dp-trust">
        <h2>신뢰 수준</h2>
        <p className="small">
          모든 결과는 신뢰 모드 {TRUST_MODE_TEXT.L} 이다. 아래 운영 전환 조건이 모두 충족되기 전에는 신뢰 모드 O 결과를 만들지 않는다.
        </p>
        <ul className="small muted">
          {DP_TRANSITION_CONDITIONS.map(([id, text]) => (
            <li key={id}>
              <span className="mono">{id}</span> {text}
            </li>
          ))}
        </ul>
      </div>
      <div className="card">
        <h2>표본</h2>
        <Loadable state={samples}>
          {(v) => (
            <>
              {v.settings ? (
                <p className="small muted" data-testid="dp-settings">
                  표본 비율 {v.settings.rate} · 하루 상한 {v.settings.daily_cap}건 · 보관 {v.settings.retention_days}일 · 집계 창 {v.settings.window_n}건
                  {v.settings.force ? " · 표본 강제 모드" : ""}
                </p>
              ) : null}
              <DataTable
                columns={[
                  { key: "id", header: "표본", render: (r: DpSampleRow) => <span className="mono">{r.sample_id}</span> },
                  { key: "ref", header: "요청 참조값", render: (r: DpSampleRow) => <span className="mono">{shortRef(r.request_ref, 12)}</span> },
                  { key: "dest", header: "목적지", render: (r: DpSampleRow) => r.dest_id ?? "-" },
                  { key: "reg", header: "등록 ID", render: (r: DpSampleRow) => <span className="mono">{r.dp_reg_id ?? "-"}</span> },
                  { key: "state", header: "상태", render: (r: DpSampleRow) => `${SAMPLE_STATE[r.state] ?? r.state}${r.purged ? " · 평문 삭제" : ""}` },
                  { key: "code", header: "결과", render: (r: DpSampleRow) => <AuditCodeBadge code={r.code} /> },
                  { key: "exp", header: "보관 기한", render: (r: DpSampleRow) => r.expires_at ?? "-" },
                ]}
                rows={v.rows}
                rowKey={(r) => r.sample_id}
                empty="표본 없음"
              />
            </>
          )}
        </Loadable>
      </div>
      <div className="grid-2">
        <div className="card">
          <h2>등록부</h2>
          <Loadable state={registry}>
            {(v) => (
              <DataTable
                columns={[
                  { key: "id", header: "등록 ID", render: (r: DpRegistryRow) => <span className="mono">{r.dp_reg_id}</span> },
                  { key: "model", header: "모델", render: (r: DpRegistryRow) => `${r.model_id} · ${shortRef(r.model_hash, 10)}` },
                  { key: "cap", header: "용량", render: (r: DpRegistryRow) => `${r.capacity}${r.trailing === "gemma" ? " · trailing" : ""}` },
                  { key: "status", header: "상태", render: (r: DpRegistryRow) => r.status },
                  { key: "vk", header: "검증 키 해시", render: (r: DpRegistryRow) => <span className="mono">{shortRef(r.vk_sha256, 10)}</span> },
                ]}
                rows={v.rows}
                rowKey={(r) => r.dp_reg_id}
                empty="등록 항목 없음"
              />
            )}
          </Loadable>
        </div>
        <div className="card">
          <h2>기준선·집계</h2>
          <Loadable state={baseline}>
            {(v) => (
              <DataTable
                columns={[
                  { key: "id", header: "등록 ID", render: (r: DpBaselineRow) => <span className="mono">{r.dp_reg_id}</span> },
                  {
                    key: "base",
                    header: "기준선",
                    render: (r: DpBaselineRow) => (r.baseline ? `${r.baseline.k}/${r.baseline.n} 일치 · u ${r.baseline.u} · m* ${r.baseline.m_star}` : "없음"),
                  },
                  {
                    key: "agg",
                    header: "최근 집계",
                    render: (r: DpBaselineRow) => (
                      <span data-testid={`dp-agg-${r.dp_reg_id}`}>
                        {r.aggregate.verdict ? <AuditCodeBadge code={r.aggregate.verdict} /> : "판정 없음"} 불일치 {r.aggregate.mismatches}/{r.aggregate.n}
                      </span>
                    ),
                  },
                ]}
                rows={v.rows}
                rowKey={(r) => r.dp_reg_id}
                empty="기준선 없음"
              />
            )}
          </Loadable>
        </div>
      </div>
      <div className="card">
        <h2>정지 제안</h2>
        <label className="small">
          결정 사유{" "}
          <input value={reason} maxLength={120} onChange={(e) => setReason(e.target.value)} aria-label="결정 사유" />
        </label>
        <Loadable state={proposals}>
          {(v) => (
            <DataTable
              columns={[
                { key: "id", header: "제안", render: (r: DpProposalRow) => <span className="mono">{r.proposal_id}</span> },
                { key: "what", header: "내용", render: (r: DpProposalRow) => <span data-testid={`dp-prop-${r.proposal_id}`}>{proposalText(r)}</span> },
                { key: "sample", header: "표본", render: (r: DpProposalRow) => <span className="mono">{r.sample_id ?? "-"}</span> },
                {
                  key: "act",
                  header: "결정",
                  render: (r: DpProposalRow) =>
                    r.decision ? (
                      `${r.decided_at ? fmtTime(r.decided_at) : ""}`
                    ) : (
                      <span className="row" style={{ gap: 4 }}>
                        <button className="btn" type="button" disabled={busy} onClick={() => void decide(r, "accept")}>
                          수락
                        </button>
                        <button className="btn" type="button" disabled={busy} onClick={() => void decide(r, "reject")}>
                          거절
                        </button>
                      </span>
                    ),
                },
              ]}
              rows={v.rows}
              rowKey={(r) => r.proposal_id}
              empty="제안 없음"
            />
          )}
        </Loadable>
      </div>
      <div className="card">
        <h2>감사 대장</h2>
        <Loadable state={ledger}>
          {(v) => (
            <DataTable
              columns={[
                { key: "ts", header: "시각", render: (r: DpLedgerRow) => fmtTime(r.ts) },
                { key: "ev", header: "사건", render: (r: DpLedgerRow) => r.event },
                { key: "id", header: "표본", render: (r: DpLedgerRow) => <span className="mono">{r.sample_id ?? "-"}</span> },
                { key: "code", header: "코드·사유", render: (r: DpLedgerRow) => r.code ?? r.reason ?? "-" },
              ]}
              rows={[...v.rows].reverse()}
              rowKey={(r) => `${r.ts}-${r.event}-${r.sample_id ?? ""}-${r.proposal_id ?? ""}`}
              empty="기록 없음"
            />
          )}
        </Loadable>
      </div>
    </>
  );
}
