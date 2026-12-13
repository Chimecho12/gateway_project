// OHTTP 상태(FR-PTH-04): key_id, KEM·KDF·AEAD 식별자(RFC 9180), 핀 상태, message/ohttp-req·res 건수, 비캡슐 응답 수.
// 텔레메트리 전달(R2-M2): core·egress 발행기의 사유별 버림 건수, 바로 보낸 정지 이벤트 수, pathmon 의 사유별 거부 건수.
import { DataTable } from "../../../shared/components/DataTable";
import { PageHead } from "../../../shared/components/Shell";
import { KeyValues, Loadable, Refresh } from "../../../shared/components/Status";
import { CLAIMS } from "../../../shared/claims";
import { shortRef } from "../../../shared/format";
import type { DeliveryView, DropReason, OhttpView, RejectReason } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";

/** RFC 9180 7절 식별자 이름. 모르는 값은 그대로 보인다. */
export const KEM: Record<string, string> = { "0x0010": "DHKEM(P-256, HKDF-SHA256)", "0x0020": "DHKEM(X25519, HKDF-SHA256)" };
const KDF: Record<string, string> = { "0x0001": "HKDF-SHA256", "0x0002": "HKDF-SHA384", "0x0003": "HKDF-SHA512" };
const AEAD: Record<string, string> = { "0x0001": "AES-128-GCM", "0x0002": "AES-256-GCM", "0x0003": "ChaCha20Poly1305" };
const PIN: Record<string, { tone: string; label: string }> = {
  match: { tone: "ok", label: "일치" },
  mismatch: { tone: "bad", label: "불일치(B-KEY 대상)" },
  unknown: { tone: "idle", label: "미확인" },
};

type Pin = OhttpView["pins"][number];

const DROP: Record<DropReason, string> = { queue_full: "큐 가득 참", network: "전송 실패", rejected: "수신 거부", urgent_failed: "정지 이벤트 전송 실패" };
const REJECT: Record<RejectReason, string> = { signature: "서명", format: "형식", source: "출처", stale: "신선도", replay: "재전송" };

export function DeliveryCard() {
  const state = useApi<DeliveryView>("/v1/pathmon/delivery", 5000);
  return (
    <div className="card">
      <h2>텔레메트리 전달</h2>
      <p className="small muted">{CLAIMS.delivery}</p>
      <Loadable state={state}>
        {(d) => (
          <>
            <DataTable<[string, DeliveryView["emitters"]["core"]]>
              rows={Object.entries(d.emitters) as [string, DeliveryView["emitters"]["core"]][]}
              rowKey={([name]) => name}
              empty="발행기 없음"
              columns={[
                { key: "n", header: "발행기", render: ([name]) => name },
                { key: "d", header: "버림", render: ([name, e]) => <span data-testid={`dropped-${name}`}>{e ? e.dropped : "응답 없음"}</span> },
                {
                  key: "r",
                  header: "사유별",
                  render: ([, e]) =>
                    e ? (Object.entries(e.dropped_by_reason) as [DropReason, number][]).map(([r, n]) => `${DROP[r] ?? r} ${n}`).join(" · ") : "-",
                },
                { key: "u", header: "바로 보낸 정지 이벤트", render: ([, e]) => (e ? e.urgent_sent : "-") },
                { key: "p", header: "PC02 저장 확인 필요", render: ([, e]) => e?.pc02_pending ?? "-" },
                {
                  key: "s",
                  header: "봉인 저장소 쓰기 실패",
                  render: ([, e]) => e?.store_write_failed === true ? "있음" : e?.store_write_failed === false ? "없음" : "-",
                },
              ]}
            />
            <p className="small muted" data-testid="receiver-rejected">
              pathmon 거부:{" "}
              {(Object.entries(d.receiver.rejected_by_reason) as [RejectReason, number][]).map(([r, n]) => `${REJECT[r] ?? r} ${n}`).join(" · ")}
              {" "}(재전송 장부 {d.receiver.ledger.persistent ? "파일" : d.receiver.ledger.fence ? "재시작 울타리" : "메모리"})
            </p>
          </>
        )}
      </Loadable>
    </div>
  );
}

export function OhttpPage() {
  const state = useApi<OhttpView>("/v1/pathmon/ohttp", 5000);
  return (
    <>
      <PageHead title="OHTTP 상태" lead={`${CLAIMS.ohttpEffect} ${CLAIMS.ohttpEnd}`} right={<Refresh onClick={state.reload} updatedAt={state.updatedAt} loading={state.loading} />} />
      <Loadable state={state}>
        {(o) => {
          const req = o.counts["message/ohttp-req"];
          const res = o.counts["message/ohttp-res"];
          return (
            <>
              <div className="grid-3">
                <div className="card">
                  <h3>message/ohttp-req</h3>
                  <p className="stat" data-testid="ohttp-req">
                    {req}
                  </p>
                  <p className="small muted">egress 가 릴레이로 보낸 캡슐 요청 수</p>
                </div>
                <div className="card">
                  <h3>message/ohttp-res</h3>
                  <p className="stat">{res}</p>
                  <p className="small muted">캡슐로 돌아온 응답 수</p>
                </div>
                <div className="card">
                  <h3>비캡슐 응답</h3>
                  <p className="stat" style={o.unencapsulated_responses > 0 ? { color: "var(--c-bad)" } : undefined}>
                    {o.unencapsulated_responses}
                  </p>
                  <p className="small muted">정책: {o.unencapsulated_policy ?? "-"}(캡슐이 아닌 응답은 T-RES)</p>
                </div>
              </div>
              <div className="card">
                <h2>현재 키 설정</h2>
                <KeyValues
                  items={[
                    ["key_id", <strong>{o.key_id ?? "-"}</strong>],
                    ["KEM", `${o.kem_id} ${KEM[o.kem_id] ?? ""}`.trim()],
                    ["KDF", `${o.kdf_id} ${KDF[o.kdf_id] ?? ""}`.trim()],
                    ["AEAD", `${o.aead_id} ${AEAD[o.aead_id] ?? ""}`.trim()],
                    ["묶음", o.suite],
                    ["키 설정 SHA-256", <span className="mono" title={o.key_config_sha256 ?? ""}>{shortRef(o.key_config_sha256, 24)}</span>],
                  ]}
                />
              </div>
              <div className="card">
                <h2>키 고정값(핀)</h2>
                <DataTable<Pin>
                  rows={o.pins}
                  rowKey={(p) => `${p.dest_id}-${p.key_id}`}
                  empty="정책에 핀이 없다"
                  columns={[
                    { key: "d", header: "목적지", render: (p) => p.dest_id },
                    { key: "k", header: "key_id", render: (p) => p.key_id },
                    { key: "h", header: "고정한 키 설정 SHA-256", render: (p) => <span className="mono" title={p.config_sha256}>{shortRef(p.config_sha256, 24)}</span> },
                    {
                      key: "s",
                      header: "상태",
                      render: (p) => <span className={`badge tone-${PIN[p.state]?.tone ?? "idle"}`}>{PIN[p.state]?.label ?? p.state}</span>,
                    },
                  ]}
                />
                <p className="small muted">핀 대조는 egress 송신 검사(TransportGuard)의 B-KEY 자리다. 기본은 꺼져 있고(N2SF_GUARD_CHECKS 에 key 를 더하면 켜짐) 본구현과 핀 갱신 화면은 12/7 뒤다. 핀 갱신은 관리자 승인 뒤 정책 서명으로만 한다.</p>
              </div>
            </>
          );
        }}
      </Loadable>
      <DeliveryCard />
    </>
  );
}
