// 정책 화면(IF-UI-02): 서명된 정책 묶음의 승인 목록 읽기(목적지 상한, 승인 노드 키·모델 해시, 상태).
// 정책 초안 → 서명 → 배포 화면과 범위표 빈칸 현황은 12/7 뒤다.
import { ExperimentBanner, LaterBanner, experimentReasons } from "../../../shared/components/Banner";
import { DataTable } from "../../../shared/components/DataTable";
import { GradeMark } from "../../../shared/components/GradeMark";
import { PageHead } from "../../../shared/components/Shell";
import { KeyValues, Loadable, Refresh } from "../../../shared/components/Status";
import { CodeList } from "../../../shared/components/CodeBadge";
import { shortRef } from "../../../shared/format";
import type { PolicyView } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";

type Dest = PolicyView["destinations"][number];

export function PolicyPage() {
  const state = useApi<PolicyView>("/v1/policy", 10000);
  return (
    <>
      <PageHead
        title="정책"
        lead="control 이 서명을 확인해 적재한 현재 정책 묶음의 승인 목록이다. 정지는 자동(닫는 방향)으로 될 수 있고, 재개는 관리자 승인과 정책 서명 키 서명을 거친다."
        right={<Refresh onClick={state.reload} updatedAt={state.updatedAt} loading={state.loading} />}
      />
      <Loadable state={state}>
        {(p) => (
          <>
            <ExperimentBanner reasons={experimentReasons({ transport_mode: p.transport.mode, experiments: p.experiments })} />
            <div className="card">
              <h2>정책 판</h2>
              <KeyValues
                items={[
                  ["policy_version", <span className="mono">{p.policy_version}</span>],
                  ["scope_version(범위표 판)", <span className="mono">{p.scope_version}</span>],
                  ["묶음 해시", <span className="mono">{shortRef(p.bundle_hash, 16)}</span>],
                  ["서명 키", <span className="mono">{p.signer_key_id}</span>],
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
                  { key: "kids", header: "승인 노드 키", render: (d) => <span className="mono">{d.approved_node_kids.join(", ") || "-"}</span> },
                  {
                    key: "models",
                    header: "승인 모델(가중치 파일 SHA-256)",
                    render: (d) => (
                      <ul style={{ margin: 0, paddingLeft: 16 }}>
                        {d.approved_models.map((m) => (
                          <li key={`${m.model_id}-${m.file_sha256}`} className="small">
                            <span className="mono">{m.model_id}</span> <span className="mono muted" title={m.file_sha256}>{shortRef(m.file_sha256, 16)}</span>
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
                    { key: "role", header: "역할", render: (r) => r.role },
                  ]}
                />
              </div>
            </div>
            <LaterBanner what="정책 초안 → 서명 → 배포(재기동 없이 적재), 범위표 빈칸 현황(34칸)과 기관 기입 화면, 역할별 허용 템플릿·목적지 편집은 발표 뒤에 완성한다." />
          </>
        )}
      </Loadable>
    </>
  );
}
