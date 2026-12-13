// 흐름도(FR-PTH-02, NFR-USE-03 의 첫째 가시화). 단말 묶음 → core → egress → 릴레이 A·B → 노드.
// 선마다 보호 방식·건수·상태색·최근 판정 코드를 보이고, 선을 고르면 그 구간의 '누가 무엇을 보는가' 표를 연다.
import { useCallback, useMemo, useState, type ReactNode } from "react";
import { ExperimentBanner, experimentReasons } from "../../../shared/components/Banner";
import { CodeList } from "../../../shared/components/CodeBadge";
import { DataTable } from "../../../shared/components/DataTable";
import { FlowDiagram, type FlowEdgeSpec, type FlowNodeSpec } from "../../../shared/components/FlowDiagram";
import { PageHead } from "../../../shared/components/Shell";
import { KeyValues, Loadable, Refresh } from "../../../shared/components/Status";
import { CLAIMS } from "../../../shared/claims";
import { RESULT_LABEL, toneOfHealth, toneOfResult } from "../../../shared/codes";
import { countsText, fmtTime, shortRef } from "../../../shared/format";
import { navigate } from "../../../shared/router";
import type { FlowView, OhttpView, RequestList, Segment, SegmentId } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";

const HEALTH_LABEL: Record<string, string> = { ok: "정상", warn: "주의", bad: "이상" };
const SEGMENT_NAME: Record<SegmentId, string> = {
  "terminal-core": "단말 → core",
  "core-egress": "core → egress",
  "core-node_int": "core → 내부 AI",
  "egress-relay": "egress → 릴레이 A",
  "relay-node": "릴레이 → 외부 노드",
};
const RELAY_B = "relay-b";

function topCodes(codes: Record<string, number>, n = 3): string[] {
  return Object.entries(codes)
    .sort((a, b) => b[1] - a[1])
    .slice(0, n)
    .map(([c, k]) => `${c}×${k}`);
}

function destBadge(status: string | null | undefined): ReactNode {
  const tone = status === "suspended" ? "bad" : status === "active" ? "ok" : "idle";
  const label = status === "suspended" ? "정지" : status === "active" ? "활성" : "미상";
  return <span className={`badge tone-${tone}`}>{label}</span>;
}

/** 흐름도 자료를 노드·선 명세로 바꾼다. 화면 시험이 이 함수의 결과를 그대로 본다. */
export function buildFlow(flow: FlowView, ohttp: OhttpView | null): { nodes: FlowNodeSpec[]; edges: FlowEdgeSpec[] } {
  const seg = new Map(flow.segments.map((s) => [s.segment_id, s]));
  const relayA = flow.relays[0];
  const ext = flow.destinations.find((d) => d.dest_id !== "int-ai") ?? flow.destinations[0];
  const intAi = flow.destinations.find((d) => d.dest_id === "int-ai");
  const keyLine = ohttp && ohttp.key_id !== null ? `key_id ${ohttp.key_id}` : "key_id -";
  const extStatus = ext?.status === "suspended" ? "정지" : ext?.status === "active" ? "활성" : "상태 미상";
  const nodes: FlowNodeSpec[] = [
    { id: "terminal", title: "단말 묶음", meta: ["업무망", `${seg.get("terminal-core")?.count ?? 0}건`], x: 0, y: 150, tone: "info" },
    { id: "core", title: "core", meta: ["경계 VM · 판정", flow.policy_version], x: 300, y: 150, tone: "info" },
    { id: "egress", title: "egress", meta: ["경계 VM · 송신", `전송 방식 ${flow.transport_mode}`], x: 600, y: 50, tone: "info" },
    { id: "node_int", title: "내부 AI", meta: [intAi ? `${intAi.dest_id} · ${intAi.count}건` : "int-ai"], x: 600, y: 290, tone: toneOfHealth(intAi?.health) },
    {
      id: "relay",
      title: `릴레이 A ${relayA?.relay_id ?? ""}`.trim(),
      meta: ["기관 밖 · 다른 운영 주체", `${relayA?.count ?? 0}건`],
      x: 960,
      y: -20,
      tone: toneOfHealth(relayA?.health),
    },
    { id: RELAY_B, title: "릴레이 B", meta: ["전환 대기(PC05, 12/7 뒤)"], x: 960, y: 190, tone: "idle", dashed: true },
    {
      id: "node",
      title: `외부 노드 ${ext?.dest_id ?? ""}`.trim(),
      meta: [`목적지 ${extStatus}`, `${ext?.count ?? 0}건`],
      x: 1300,
      y: 90,
      tone: ext?.status === "suspended" ? "bad" : toneOfHealth(ext?.health),
    },
  ];
  const edge = (id: SegmentId, source: string, target: string, extra: string[] = []): FlowEdgeSpec | null => {
    const s = seg.get(id);
    if (!s) return null;
    const codes = s.last_codes.length ? `최근 ${s.last_codes.join(", ")}` : topCodes(s.codes).join(" ") || "코드 없음";
    return {
      id,
      source,
      target,
      title: s.protection,
      lines: [...extra, `${s.count}건 · ${HEALTH_LABEL[s.health] ?? s.health}`, codes],
      tone: toneOfHealth(s.health),
    };
  };
  const ohttpCount = ohttp?.counts["message/ohttp-req"] ?? 0;
  const edges = [
    edge("terminal-core", "terminal", "core"),
    edge("core-egress", "core", "egress"),
    edge("core-node_int", "core", "node_int"),
    edge("egress-relay", "egress", "relay", [`message/ohttp-req ${ohttpCount}건 · ${keyLine}`, `릴레이 ${relayA?.relay_id ?? "-"}`]),
    edge("relay-node", "relay", "node", [keyLine]),
  ].filter((e): e is FlowEdgeSpec => e !== null);
  edges.push(
    { id: "egress-relay-b", source: "egress", target: RELAY_B, title: "OHTTP 캡슐(대기)", lines: ["전환은 관리자 승인 뒤"], tone: "idle", dashed: true },
    { id: "relay-b-node", source: RELAY_B, target: "node", title: "OHTTP 캡슐(대기)", lines: ["12/7 뒤"], tone: "idle", dashed: true },
  );
  return { nodes, edges };
}

function SeesTable({ s }: { s: Segment }) {
  return (
    <div data-testid="sees-table">
      <h3>누가 무엇을 보는가: {SEGMENT_NAME[s.segment_id] ?? s.segment_id}</h3>
      <div className="table-wrap">
        <table className="data">
          <thead>
            <tr>
              <th scope="col">보는 쪽</th>
              <th scope="col">보는 것</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(s.sees).map(([who, what]) => (
              <tr key={who}>
                <td>
                  <strong>{who}</strong>
                </td>
                <td>{what}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div style={{ marginTop: 8 }}>
        <KeyValues
          items={[
            ["보호 방식", s.protection],
            ["건수", `${s.count}건`],
            ["판정", countsText(s.verdicts)],
            ["경로별", countsText(s.transports)],
            ["코드 누계", topCodes(s.codes, 8).join(", ") || "없음"],
            ["최근 판정 코드", <CodeList codes={s.last_codes} />],
            ["마지막 이벤트", fmtTime(s.last_ts)],
            ["상태", <span className={`badge tone-${toneOfHealth(s.health)}`}>{HEALTH_LABEL[s.health] ?? s.health}</span>],
          ]}
        />
      </div>
    </div>
  );
}

function RelayBNote() {
  return (
    <div data-testid="sees-table">
      <h3>누가 무엇을 보는가: 릴레이 B(대기)</h3>
      <p className="small">
        릴레이 B 는 릴레이 A 장애 때 관리자 승인으로 전환할 예비 경로다(PC05). 전환 제안·승인 흐름과 B 운영 주체 분리 배치는 12/7 뒤에 완성한다. 지금은 건수가 없다.
      </p>
    </div>
  );
}

export function FlowPage() {
  const flow = useApi<FlowView>("/v1/pathmon/flow", 2000);
  const ohttp = useApi<OhttpView>("/v1/pathmon/ohttp", 2000);
  const recent = useApi<RequestList>("/v1/pathmon/requests?limit=8", 2000);
  const [selected, setSelected] = useState<string | null>("egress-relay");
  const onSelect = useCallback((id: string) => setSelected(id), []);
  const spec = useMemo(() => (flow.data ? buildFlow(flow.data, ohttp.data) : null), [flow.data, ohttp.data]);
  return (
    <>
      <PageHead title="흐름도" lead={`${CLAIMS.ohttpScope} ${CLAIMS.inside}`} right={<Refresh onClick={flow.reload} updatedAt={flow.updatedAt} loading={flow.loading} />} />
      <Loadable state={flow}>
        {(f) => {
          const seg = f.segments.find((s) => s.segment_id === selected);
          return (
            <>
              <ExperimentBanner reasons={experimentReasons({ transport_mode: f.transport_mode })} />
              <div className="card">
                {spec ? <FlowDiagram label="경로 흐름도" nodes={spec.nodes} edges={spec.edges} selected={selected} onSelectEdge={onSelect} /> : null}
                <p className="small muted">
                  선 이름표를 누르면 그 구간을 누가 보는지 아래에 연다. 선 색: 초록 정상, 주황 주의(차단 코드 있음), 빨강 이상(노드 쪽 위반 코드). 점선은 대기 경로다.
                </p>
              </div>
              <div className="grid-2">
                <div className="card">
                  {seg ? <SeesTable s={seg} /> : selected?.includes("relay-b") ? <RelayBNote /> : <p className="muted">구간을 고르면 여기에 보인다.</p>}
                </div>
                <div className="card">
                  <h3>구간 목록</h3>
                  <DataTable<Segment>
                    rows={f.segments}
                    rowKey={(s) => s.segment_id}
                    selectedKey={selected}
                    onRowClick={(s) => setSelected(s.segment_id)}
                    rowLabel={(s) => `${SEGMENT_NAME[s.segment_id] ?? s.segment_id} 구간 보기`}
                    columns={[
                      { key: "n", header: "구간", render: (s) => SEGMENT_NAME[s.segment_id] ?? s.segment_id },
                      { key: "p", header: "보호 방식", render: (s) => <span className="small">{s.protection}</span> },
                      { key: "c", header: "건수", render: (s) => s.count },
                      { key: "h", header: "상태", render: (s) => <span className={`badge tone-${toneOfHealth(s.health)}`}>{HEALTH_LABEL[s.health] ?? s.health}</span> },
                      { key: "l", header: "최근 코드", render: (s) => <CodeList codes={s.last_codes} empty="-" /> },
                    ]}
                  />
                  <h3>목적지</h3>
                  <KeyValues
                    items={f.destinations.map((d): [string, ReactNode] => [
                      d.dest_id,
                      <span>
                        {destBadge(d.status)} {d.count}건 · {countsText(d.transports)}
                      </span>,
                    ])}
                  />
                </div>
              </div>
              <div className="card">
                <h3>최근 요청(누르면 요청 추적)</h3>
                <Loadable state={recent}>
                  {(r) => (
                    <DataTable
                      rows={r.requests}
                      rowKey={(q) => q.request_ref}
                      onRowClick={(q) => navigate("trace", q.request_ref)}
                      rowLabel={(q) => `요청 ${shortRef(q.request_ref)} 추적`}
                      columns={[
                        { key: "t", header: "시각", render: (q) => fmtTime(q.ts) },
                        { key: "r", header: "요청 참조값", render: (q) => <span className="mono">{shortRef(q.request_ref)}</span> },
                        { key: "v", header: "판정", render: (q) => <span className={`badge tone-${toneOfResult(q.verdict)}`}>{RESULT_LABEL[q.verdict] ?? q.verdict}</span> },
                        { key: "c", header: "코드", render: (q) => <CodeList codes={q.codes} empty="-" /> },
                        { key: "p", header: "경로", render: (q) => q.transport ?? "-" },
                      ]}
                    />
                  )}
                </Loadable>
              </div>
            </>
          );
        }}
      </Loadable>
    </>
  );
}
