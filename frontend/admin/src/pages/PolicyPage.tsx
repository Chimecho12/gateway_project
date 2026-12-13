// 정책 화면(IF-UI-02, FR-OPS-01): 운영 중 묶음(판·승인서·적재 상태), 승인 목록과 근거(GOV-REF-01),
// 정책 초안·차이·2인 승인(FR-OPS-03, GOV-POL-01), 판 이력(GOV-POL-02), 검사 범위표 현황(FR-OPS-08).
// 서명·배포는 관리 PC 도구가 승인된 초안만 받아 한다(결정 4). 관리 API 정본 경로는 /admin/* 다.
import type { ReactNode } from "react";
import { ErrorBanner, ExperimentBanner, LaterBanner, experimentReasons } from "../../../shared/components/Banner";
import { DataTable } from "../../../shared/components/DataTable";
import { GradeMark } from "../../../shared/components/GradeMark";
import { PageHead } from "../../../shared/components/Shell";
import { KeyValues, Loadable, Refresh } from "../../../shared/components/Status";
import { CodeList } from "../../../shared/components/CodeBadge";
import { fmtTime, shortRef } from "../../../shared/format";
import type { PolicyView, Provenance } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";
import { PolicyDrafts } from "./PolicyDrafts";
import { PolicyVersionsCard, ScopeStatus } from "./PolicyScope";

type Dest = PolicyView["destinations"][number];

/** 승인 노드·모델의 근거 한 줄: 출처, 승인 초안(기준 판이면 provision), 등록자 → 승인자 참조값. */
export function ProvenanceLine({ p }: { p: Provenance | null | undefined }): ReactNode {
  if (!p) return <span className="muted small">근거 없음(판 4·5 묶음)</span>;
  const who = p.approved_in === "provision" ? "기준 판(프로비저닝)" : `초안 ${p.approved_in ?? "-"} · ${p.registered_by ?? "-"} → ${p.approved_by ?? "-"}`;
  return (
    <span className="small muted" title={p.source}>
      {p.source} · <span className="mono">{who}</span>
    </span>
  );
}

function LoaderStatus({ p }: { p: PolicyView }) {
  const l = p.loader;
  if (!l?.last_rejection) return <span className="badge tone-ok">정상 적재(거부 없음)</span>;
  const r = l.last_rejection;
  return (
    <ErrorBanner
      message={`정책 묶음 거부(Rejected, ${fmtTime(r.at)}): ${r.kind === "rollback" ? "더 낮은 발행 번호(롤백)" : "서명·형식 검증 실패"}${r.issue !== null ? ` · 발행 번호 ${r.issue}` : ""}${r.draft_id ? ` · 초안 ${r.draft_id}` : ""}. 이전 판(${l.policy_version}, 발행 번호 ${l.issue})을 그대로 쓴다. 누적 거부 ${l.rejected}건`}
    />
  );
}

/** 릴레이 역할(판 8: 주·예비. 판 4~7 의 ohttp_relay 는 주로 읽는다, FR-LAB-08) */
const RELAY_ROLE: Record<string, string> = { primary: "주", backup: "예비(전환은 2인 승인·서명 뒤)", ohttp_relay: "주(예전 표기)" };

export function PolicyPage() {
  const state = useApi<PolicyView>("/admin/policy", 10000);
  return (
    <>
      <PageHead
        title="정책"
        lead="control 이 서명·승인서를 확인해 적재한 현재 정책 묶음이다. 바꾸려면 초안을 만들고 다른 관리자가 승인한 뒤 관리 PC 도구가 서명·배포한다. 정지는 자동(닫는 방향)으로 될 수 있고, 재개는 두 관리자 승인을 거친다."
        right={<Refresh onClick={state.reload} updatedAt={state.updatedAt} loading={state.loading} />}
      />
      <Loadable state={state}>
        {(p) => (
          <>
            <ExperimentBanner reasons={experimentReasons({ transport_mode: p.transport.mode, experiments: p.experiments })} />
            <div className="card">
              <h2>정책 판</h2>
              <LoaderStatus p={p} />
              <KeyValues
                items={[
                  ["policy_version", <span className="mono">{p.policy_version}</span>],
                  ["발행 번호 · 묶음 판", `${p.issue} · 판 ${p.bundle_version}`],
                  ["scope_version(범위표 판)", <span className="mono">{p.scope_version}</span>],
                  ["범위표 해시", <span className="mono" title={p.scope_sha256 ?? ""}>{p.scope_sha256 ? shortRef(p.scope_sha256, 16) : "-(판 4·5)"}</span>],
                  ["묶음 해시", <span className="mono">{shortRef(p.bundle_hash, 16)}</span>],
                  ["서명 키", <span className="mono">{p.signer_key_id}</span>],
                  [
                    "2인 승인",
                    p.approval ? (
                      <span data-testid="approval-summary">
                        초안 <span className="mono">{p.approval.draft_id}</span> · 작성자 <span className="mono">{p.approval.author_ref}</span> → 승인자{" "}
                        <span className="mono">{p.approval.approver_ref}</span> · {fmtTime(p.approval.approved_at)} · {p.approval.key_id ?? "-"}
                      </span>
                    ) : (
                      "기준 판(프로비저닝, 승인서 없음)"
                    ),
                  ],
                  ["전송 방식", p.transport.mode],
                  ["비캡슐 응답", p.transport.unencapsulated_response],
                  ["패딩", p.transport.padding.enabled ? `켬(${p.transport.padding.bucket_bytes}바이트 구간)` : "끔"],
                  ["자동 정지 코드", <CodeList codes={p.auto_rules.suspend_on} />],
                ]}
              />
            </div>
            <div className="card">
              <h2>목적지 승인 목록</h2>
              <DataTable<Dest>
                rows={p.destinations}
                rowKey={(d) => d.dest_id}
                columns={[
                  { key: "id", header: "목적지", render: (d) => <strong>{d.dest_id}</strong> },
                  { key: "op", header: "운영 주체", render: (d) => d.operator },
                  { key: "ceil", header: "등급 상한", render: (d) => <GradeMark grade={d.grade_ceiling} /> },
                  { key: "route", header: "경로", render: (d) => d.route },
                  {
                    key: "status",
                    header: "상태",
                    render: (d) => (
                      <span className={`badge tone-${d.status === "suspended" ? "bad" : d.status === "active" ? "ok" : "idle"}`}>
                        {d.status === "suspended" ? "정지" : d.status === "active" ? "활성" : "알 수 없음"}
                      </span>
                    ),
                  },
                  {
                    key: "kids",
                    header: "승인 노드 키(근거)",
                    render: (d) =>
                      d.approved_node_kids.length ? (
                        <ul style={{ margin: 0, paddingLeft: 16 }}>
                          {d.approved_node_kids.map((kid) => (
                            <li key={kid}>
                              <span className="mono">{kid}</span> <ProvenanceLine p={d.approved_nodes?.find((n) => n.kid === kid)?.provenance} />
                            </li>
                          ))}
                        </ul>
                      ) : (
                        "-"
                      ),
                  },
                  {
                    key: "models",
                    header: "승인 모델(가중치 파일 SHA-256 · 근거)",
                    render: (d) => (
                      <ul style={{ margin: 0, paddingLeft: 16 }}>
                        {d.approved_models.map((m) => (
                          <li key={`${m.model_id}-${m.file_sha256}`} className="small">
                            <span className="mono">{m.model_id}</span> <span className="mono muted" title={m.file_sha256}>{shortRef(m.file_sha256, 16)}</span>{" "}
                            <ProvenanceLine p={m.provenance} />
                          </li>
                        ))}
                      </ul>
                    ),
                  },
                ]}
              />
            </div>
            <div className="grid-2">
              <div className="card">
                <h2>OHTTP 키 고정값(핀)</h2>
                <DataTable
                  rows={p.transport.key_pins}
                  rowKey={(k) => `${k.dest_id}-${k.key_id}`}
                  columns={[
                    { key: "d", header: "목적지", render: (k) => k.dest_id },
                    { key: "k", header: "key_id", render: (k) => k.key_id },
                    { key: "h", header: "키 설정 SHA-256", render: (k) => <span className="mono" title={k.config_sha256 ?? ""}>{shortRef(k.config_sha256 ?? null, 16)}</span> },
                  ]}
                />
              </div>
              <div className="card">
                <h2>릴레이</h2>
                <DataTable
                  rows={p.transport.relays}
                  rowKey={(r) => r.relay_id}
                  columns={[
                    { key: "id", header: "릴레이", render: (r) => r.relay_id },
                    { key: "op", header: "운영 주체", render: (r) => r.operator },
                    { key: "role", header: "역할", render: (r) => RELAY_ROLE[r.role] ?? r.role },
                  ]}
                />
              </div>
            </div>
          </>
        )}
      </Loadable>
      <PolicyDrafts onChanged={state.reload} />
      <PolicyVersionsCard />
      <ScopeStatus />
      <LaterBanner what="범위표 기본값 칸을 기관이 채우는 기입 화면과 역할별 허용 템플릿·목적지 편집 화면은 뒤에 한다. 지금은 초안 편집기(JSON)로 바꾸고 2인 승인을 거친다." />
    </>
  );
}
