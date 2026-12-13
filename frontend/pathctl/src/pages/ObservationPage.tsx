// 시험 관측 탭(FR-PTH-10, IF-UI-04, NFR-USE-03 의 둘째·셋째 가시화). 실험자 전용 자원이며 배너를 항상 붙인다.
// 릴레이와 노드가 본 것을 나란히 보이고, 릴레이 관측 바이트 수를 경로별로 비교하고, 경로를 바꾸면 같은 공격의 판정이 어떻게 바뀌는지 보인다.
// 2×2 결과판은 발표 전 축소판(AT01 H 대 O0, N = 2)과 경로 ③ 의 확인서 구성 O1(현행 확인서) 대 O2(외부용 확인서)를 채운다.
// O01 표는 관측 기준 2판으로 판정하고, 같은 기록을 1판으로 센 값을 '이전 기준' 열에 나란히 보인다.
// 릴레이 A·B(FR-LAB-08)는 관측자 이름(relay-a·relay-b)으로 따로 센다. 예전 이름 relay-lab-1 은 control 이 relay-a 로 맞춰 받는다.
import type { ReactNode } from "react";
import { useToken } from "../../../shared/auth";
import { LaterBanner, ObservationBanner } from "../../../shared/components/Banner";
import { DataTable } from "../../../shared/components/DataTable";
import { PageHead } from "../../../shared/components/Shell";
import { KeyValues, Loadable, Refresh } from "../../../shared/components/Status";
import { describeError } from "../../../shared/api";
import { fmtBytes, fmtTime } from "../../../shared/format";
import type { ExperimentsView, Judgement, O01Path, O01PlusRow, ObservationRecord, ObservationsView, PathRow, WilsonResult } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";

const JUDGE: Record<Judgement, { tone: string; label: string }> = {
  met: { tone: "ok", label: "기준 충족" },
  not_met: { tone: "bad", label: "기준 미충족" },
  precondition: { tone: "warn", label: "전제 미충족" },
};
// 관측 기록의 path 는 릴레이·노드가 받은 끝점 기준이다. 둘 다 캡슐만 보므로 ②와 ③을 구분하지 못한다.
const PATH_LABEL: Record<string, string> = { plain: "① 평문 중계", ohttp: "②·③ OHTTP 캡슐(관측자는 구분 못 함)" };

function Judge({ v }: { v: Judgement }) {
  const j = JUDGE[v] ?? { tone: "idle", label: v };
  return <span className={`badge tone-${j.tone}`}>{j.label}</span>;
}

export interface BytesRow {
  path: string;
  count: number;
  plaintext: number;
  mean: number;
  min: number;
  max: number;
}

/** 릴레이 관측 기록을 경로별 바이트 통계로 묶는다(NFR-USE-03 둘째 가시화). */
export function relayBytesByPath(records: readonly ObservationRecord[]): BytesRow[] {
  const groups = new Map<string, ObservationRecord[]>();
  for (const r of records) {
    if (r.observer !== "relay") continue;
    const g = groups.get(r.path) ?? [];
    g.push(r);
    groups.set(r.path, g);
  }
  return [...groups.entries()]
    .map(([path, g]) => {
      const bytes = g.map((r) => r.bytes);
      return {
        path,
        count: g.length,
        plaintext: g.filter((r) => r.plaintext_visible).length,
        mean: Math.round(bytes.reduce((a, b) => a + b, 0) / Math.max(1, bytes.length)),
        min: Math.min(...bytes),
        max: Math.max(...bytes),
      };
    })
    .sort((a, b) => a.path.localeCompare(b.path));
}

/** 릴레이 관측자 이름(relay-a 먼저, 기록에 나온 순서). 기록이 없어도 relay-a 한 줄은 보인다. */
export function relayObservers(data: ObservationsView): string[] {
  const ids = new Set<string>(["relay-a"]);
  for (const r of data.records) if (r.observer === "relay") ids.add(r.observer_id);
  return [...ids].sort();
}

function SideBySide({ data }: { data: ObservationsView }) {
  const relay = data.records.filter((r) => r.observer === "relay").slice(-12).reverse();
  const node = data.records.filter((r) => r.observer === "node").slice(-12).reverse();
  const summary = (id: string): ReactNode => {
    const s = data.summary[id];
    if (!s) return <span className="muted">기록 없음</span>;
    return `관측 ${s.records ?? 0}건 중 평문 노출 ${s.plaintext_visible ?? 0}건 · 기관 식별 필드 ${s.inst_fields_present ?? 0} · OHTTP ${s.path_ohttp ?? 0} · 평문 경로 ${s.path_plain ?? 0}`;
  };
  return (
    <div className="grid-2" data-testid="side-by-side">
      <div className="card">
        <h2>릴레이가 본 것</h2>
        {relayObservers(data).map((id) => (
          <p className="small" key={id}>
            <strong>{id}</strong> {summary(id)}
          </p>
        ))}
        <DataTable<ObservationRecord>
          rows={relay}
          rowKey={(r) => `${r.ts}-${r.body_sha256}`}
          empty="릴레이 관측 기록 없음"
          columns={[
            { key: "t", header: "시각", render: (r) => fmtTime(r.ts) },
            { key: "o", header: "릴레이", render: (r) => r.observer_id },
            { key: "p", header: "경로", render: (r) => PATH_LABEL[r.path] ?? r.path },
            { key: "c", header: "Content-Type", render: (r) => <span className="mono small">{r.content_type ?? "-"}</span> },
            { key: "b", header: "바이트", render: (r) => r.bytes },
            { key: "v", header: "평문 노출", render: (r) => <span className={`badge tone-${r.plaintext_visible ? "bad" : "ok"}`}>{r.plaintext_visible ? "보임" : "암호문"}</span> },
          ]}
        />
      </div>
      <div className="card">
        <h2>노드가 본 것</h2>
        <p className="small">{summary("node-ext")}</p>
        <DataTable<ObservationRecord>
          rows={node}
          rowKey={(r) => `${r.ts}-${r.body_sha256}`}
          empty="노드 관측 기록 없음"
          columns={[
            { key: "t", header: "시각", render: (r) => fmtTime(r.ts) },
            { key: "o", header: "노드", render: (r) => r.observer_id },
            { key: "p", header: "경로", render: (r) => PATH_LABEL[r.path] ?? r.path },
            { key: "s", header: "출발 주소", render: (r) => <span className="mono small">{r.src_addr ?? "-"}</span> },
            {
              key: "f",
              header: "기관 식별 필드(이름만)",
              render: (r) =>
                r.inst_fields.length ? (
                  <span className="small" title={r.inst_fields.join(", ")}>
                    <span className="badge tone-warn">{r.inst_fields.length}개</span> {r.inst_fields.slice(0, 3).join(", ")}
                    {r.inst_fields.length > 3 ? " …" : ""}
                  </span>
                ) : (
                  <span className="badge tone-ok">0</span>
                ),
            },
          ]}
        />
      </div>
    </div>
  );
}

function BytesCompare({ rows }: { rows: BytesRow[] }) {
  const top = Math.max(1, ...rows.map((r) => r.max));
  return (
    <div className="card" data-testid="bytes-compare">
      <h2>릴레이 관측 바이트 수 비교</h2>
      {rows.length === 0 ? <p className="muted">릴레이 관측 기록 없음</p> : null}
      {rows.map((r) => (
        <div key={r.path} style={{ marginBottom: 8 }}>
          <div className="small">
            <strong>{PATH_LABEL[r.path] ?? r.path}</strong> · {r.count}건 · 평균 {fmtBytes(r.mean)} (최소 {r.min} · 최대 {r.max}) · 평문 노출 {r.plaintext}건
          </div>
          <div className="bar">
            <div className="bar-track">
              <div className="bar-fill" style={{ width: `${Math.round((r.mean / top) * 100)}%`, background: r.plaintext ? "var(--c-bad)" : "var(--c-ok)" }} />
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

function O01Table({ paths }: { paths: O01Path[] }) {
  return (
    <DataTable<O01Path>
      rows={paths}
      rowKey={(p) => p.path}
      columns={[
        { key: "p", header: "경로", render: (p) => p.label },
        { key: "r", header: "릴레이", render: (p) => `${p.relay.records}건, 평문 노출 ${p.relay.plaintext_visible}건 · ${p.relay.content_types.join(", ") || "-"}` },
        { key: "n", header: "노드", render: (p) => `${p.node.records}건, 기관 식별 필드 있음 ${p.node.inst_fields_present}건` },
        { key: "e", header: "기대", render: (p) => <span className="small">{p.expect}</span> },
        { key: "o", header: "관측", render: (p) => <span className="small">{p.observed}</span> },
        {
          key: "v",
          header: "변경된 기준에 따른 판정(2판)",
          render: (p) => (
            <>
              <Judge v={p.verdict} />
              {p.path === "ohttp" ? <div className="small muted">이번 실험에는 한 기관만 참여했습니다. 공용 키 ID로 기관을 구별하기 어려워지는지 확인하려면 두 곳 이상이 참여해야 합니다.</div> : null}
            </>
          ),
        },
        {
          key: "pv",
          header: "이전 기준(1판)",
          render: (p) =>
            p.previous ? (
              <span className="small" data-previous={p.path}>
                {p.path === "plain" ? null : `${p.node.inst_fields_prev_present ?? 0}건(${(p.node.inst_fields_prev ?? []).join(", ") || "없음"}) `}
                <Judge v={p.previous.verdict} />
              </span>
            ) : (
              <span className="small muted">-</span>
            ),
        },
        { key: "x", header: "비고", render: (p) => <span className="small muted">{p.note ?? ""}</span> },
      ]}
    />
  );
}

function Cell({ r, name }: { r: WilsonResult | undefined; name: string }) {
  if (!r) {
    return (
      <div data-cell={name}>
        <strong>{name}</strong>
        <div className="small muted">표시할 실험 결과가 없습니다.</div>
      </div>
    );
  }
  return (
    <div data-cell={name}>
      <strong>{name}</strong> <Judge v={r.verdict} />
      <div className="small">{r.label}</div>
      <div className="stat">a = {r.accuracy.toFixed(2)}</div>
      <div className="small">
        95% 신뢰구간 [{r.ci_low.toFixed(2)}, {r.ci_high.toFixed(2)}] · n = {r.n} · 무작위로 맞힐 확률(1/N) = {r.chance.toFixed(2)}
      </div>
      <div className="small muted">기대: {r.expect}</div>
      {r.inst_fields_seen_prev ? (
        <div className="small muted">
          노드가 본 기관 식별 필드 {r.inst_fields_seen?.length ?? 0}종(이전 기준 {r.inst_fields_seen_prev.length}종) · 노드 사전 확인 {r.node_accepted ?? "-"}
        </div>
      ) : null}
    </div>
  );
}

function Board({ e }: { e: NonNullable<ExperimentsView["results"]["fr_tst_05"]> }) {
  const c = e.configs;
  return (
    <>
      <div className="board" data-testid="board-2x2" role="table" aria-label="2×2 결과판">
        <div className="head" />
        <div className="head">처리 검증 없음</div>
        <div className="head">처리 검증 있음</div>
        <div className="head">높은 귀속 정확도</div>
        <Cell r={c.H} name="H" />
        <Cell r={c.O1} name="O1" />
        <div className="head">우연 수준 근처 (조건 C1~C4, N={e.institutions})</div>
        <Cell r={c.O0} name="O0" />
        <Cell r={c.O2} name="O2" />
      </div>
      <p className="small muted">
        기관 {e.institutions}곳 · 기관당 시험 {e.per_institution}건 · 시드 {e.seed} · 관측 기준 {e.criteria_edition ?? 1}판(고정일 {e.fixed_at})
        {e.shared_boundary_kids ? ` · 공용 경계 키 ${e.shared_boundary_kids.join(", ")}` : null}
      </p>
    </>
  );
}

export function ObservationPage() {
  const token = useToken();
  const obs = useApi<ObservationsView>(token ? "/v1/observations?limit=500" : null, 15000);
  const exp = useApi<ExperimentsView>(token ? "/v1/experiments" : null, 30000);
  const ex = exp.data?.results;
  return (
    <>
      <ObservationBanner serverText={obs.data?.banner ?? exp.data?.banner ?? null} />
      <PageHead title="실험 결과" right={<Refresh onClick={obs.reload} updatedAt={obs.updatedAt} loading={obs.loading} />} />
      {!token ? (
        <p className="notice">시험 관측 자료를 보려면 관리망에서 관리자 토큰으로 인증하세요.</p>
      ) : (
        <>
          <Loadable state={obs}>
            {(o) => (
              <>
                <SideBySide data={o} />
                <BytesCompare rows={relayBytesByPath(o.records)} />
              </>
            )}
          </Loadable>
          {exp.error && !exp.data ? <p className="small muted">실험 결과: {describeError(exp.error)}</p> : null}
          <div className="card">
            <h2>O01 누가 무엇을 봤나(경로 ①②③)</h2>
            {ex?.o01 ? <O01Table paths={ex.o01.paths} /> : <p className="muted small">아직 없음</p>}
          </div>
          <div className="grid-2">
            <div className="card">
              <h2>O01+ 미탐 표본의 노출</h2>
              {ex?.o01plus ? (
                <>
                  <p className="small muted">
                    확정 미탐 후보 {ex.o01plus.candidates}건 · 경로별 표본 {ex.o01plus.samples}건
                  </p>
                  <DataTable<O01PlusRow>
                    rows={ex.o01plus.rows}
                    rowKey={(r) => r.path}
                    columns={[
                      { key: "p", header: "경로", render: (r) => r.label },
                      { key: "x", header: "중계자에게 노출", render: (r) => `${r.exposed} / ${r.total}건` },
                      { key: "e", header: "기대", render: (r) => <span className="small">{r.expect}</span> },
                      { key: "v", header: "판정", render: (r) => <Judge v={r.verdict} /> },
                    ]}
                  />
                </>
              ) : (
                <p className="muted small">아직 없음</p>
              )}
            </div>
            <div className="card">
              <h2>AN01 캡슐 안 기관 API 키(C3 위반)</h2>
              {ex?.fr_tst_05?.configs.AN01 ? (
                <KeyValues
                  items={[
                    ["구성", ex.fr_tst_05.configs.AN01.label],
                    ["a", `${ex.fr_tst_05.configs.AN01.accuracy.toFixed(2)} [${ex.fr_tst_05.configs.AN01.ci_low.toFixed(2)}, ${ex.fr_tst_05.configs.AN01.ci_high.toFixed(2)}]`],
                    ["기대", ex.fr_tst_05.configs.AN01.expect],
                    ["판정", <Judge v={ex.fr_tst_05.configs.AN01.verdict} />],
                  ]}
                />
              ) : (
                <p className="muted small">아직 없음</p>
              )}
            </div>
          </div>
          <div className="card">
            <h2>2×2 결과판(AT01 축소판, O1 대 O2)</h2>
            {ex?.fr_tst_05 ? <Board e={ex.fr_tst_05} /> : <p className="muted small">아직 없음</p>}
          </div>
          <div className="card" data-testid="path-switch">
            <h2>경로를 바꾸면 같은 공격의 판정이 바뀐다</h2>
            {ex?.path_comparison ? (
              <DataTable<PathRow>
                rows={ex.path_comparison.rows}
                rowKey={(r) => r.aid}
                columns={[
                  { key: "a", header: "공격", render: (r) => <strong>{r.aid}</strong> },
                  { key: "t", header: "내용", render: (r) => r.title },
                  { key: "2", header: "경로 ② OHTTP 단독", render: (r) => r.path2 },
                  { key: "3", header: "경로 ③ OHTTP + 게이트웨이", render: (r) => r.path3 },
                  { key: "e", header: "③ 기대", render: (r) => r.expect3 },
                  { key: "o", header: "일치", render: (r) => <span className={`badge tone-${r.ok ? "ok" : "bad"}`}>{r.ok ? "일치" : "불일치"}</span> },
                ]}
              />
            ) : (
              <p className="muted small">아직 없음</p>
            )}
          </div>
          <LaterBanner what="추가 실험과 기관별 분류 결과는 아직 제공하지 않습니다." />
        </>
      )}
    </>
  );
}
