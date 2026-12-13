// 판정 기록 화면(FR-OPS-01, FR-LOG-06). 요청별 결정·코드·통제 ID·버전·기본값 적용 항목 수를 보이고, 행을 누르면 상세로 간다.
import { useMemo, useState } from "react";
import { ExperimentBanner } from "../../../shared/components/Banner";
import { ActionBadge, CodeList } from "../../../shared/components/CodeBadge";
import { DataTable, type Column } from "../../../shared/components/DataTable";
import { GradeMark } from "../../../shared/components/GradeMark";
import { PageHead } from "../../../shared/components/Shell";
import { Loadable, Refresh } from "../../../shared/components/Status";
import { ACTION_LABEL, DICTIONARY, RESULT_LABEL, toneOfAction } from "../../../shared/codes";
import { fmtTime, shortRef } from "../../../shared/format";
import { navigate } from "../../../shared/router";
import type { VerdictList, VerdictRecord } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";
import { useNewKeys } from "../../../shared/useNewKeys";
import "./verdicts.css";

const rowKeyOf = (r: VerdictRecord): string => r.request_ref ?? `${r.ts}`;

export interface VerdictFilter {
  action: string;
  code: string;
  dest_id: string;
  path_mode: string;
  limit: string;
}

export function verdictQuery(f: VerdictFilter): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(f)) if (v) q.set(k, v);
  const s = q.toString();
  return `/v1/verdicts${s ? `?${s}` : ""}`;
}

const COLUMNS: Column<VerdictRecord>[] = [
  { key: "ts", header: "시각", render: (r) => fmtTime(r.ts) },
  { key: "ref", header: "요청 참조값", render: (r) => <span className="mono">{shortRef(r.request_ref)}</span> },
  { key: "action", header: "결정", render: (r) => <ActionBadge action={r.action} /> },
  { key: "codes", header: "판정 코드", render: (r) => <CodeList codes={r.codes} empty="-" /> },
  { key: "controls", header: "통제 ID", render: (r) => <span className="small">{[...new Set(r.controls.map((c) => c.control_id))].join(", ") || "-"}</span> },
  { key: "grade", header: "등급", render: (r) => <GradeMark grade={r.aggregate_grade} /> },
  {
    key: "path",
    header: "경로",
    render: (r) => (
      <span>
        {r.path_mode ?? "-"}
        {r.experimental ? (
          <span className="badge tone-warn" style={{ marginLeft: 4 }}>
            실험
          </span>
        ) : null}
      </span>
    ),
  },
  { key: "dest", header: "목적지", render: (r) => r.dest_id ?? "-" },
  { key: "pv", header: "정책 버전", render: (r) => <span className="small mono">{r.policy_version ?? "-"}</span> },
  { key: "sv", header: "검사 범위표 버전", render: (r) => <span className="small mono">{r.scope_version ?? "-"}</span> },
  { key: "defaults", header: "기본값 적용 항목 수", render: (r) => r.defaults_used.length },
];

function route(r: VerdictRecord) {
  if (r.dest_id === "int-ai" || r.path_mode === "internal") return "내부 AI";
  return r.dest_id === "ext-ai" ? "외부 AI" : (r.dest_id ?? "미지정");
}

const SUMMARY_COLUMNS: Column<VerdictRecord>[] = [
  { key: "time", header: "시각", render: (r) => fmtTime(r.ts) },
  { key: "ref", header: "요청 번호", render: (r) => <span className="mono">{shortRef(r.request_ref)}</span> },
  { key: "route", header: "목적지", render: route },
  { key: "grade", header: "등급", render: (r) => <GradeMark grade={r.aggregate_grade} /> },
  { key: "action", header: "판정", render: (r) => <span className={`badge tone-${toneOfAction(r.action)}`}>{ACTION_LABEL[r.action]}</span> },
];

function Summary({ records }: { records: VerdictRecord[] }) {
  // Only count a destination as handling a request when the verdict actually allowed it.
  const counts = new Map([["외부 AI 허용", 0], ["내부 AI 허용", 0], ["차단", 0], ["보류", 0]]);
  for (const row of records) {
    const label = row.action === "PASS" ? `${route(row)} 허용` : ACTION_LABEL[row.action] ?? row.action;
    counts.set(label, (counts.get(label) ?? 0) + 1);
  }
  return (
    <section className="verdict-summary" aria-label="최근 판정 요약">
      <h2>최근 판정 요약</h2>
      <dl>
        <div><dt>조회된 요청</dt><dd>{records.length}건</dd></div>
        {Array.from(counts, ([name, count]) => (
          <div key={name}><dt>{name}</dt><dd>{count}건</dd></div>
        ))}
      </dl>
    </section>
  );
}

function SelectedRequest({ record: r }: { record: VerdictRecord }) {
  const check = r.stages.find((s) => s.stage === "import");
  return (
    <aside className="card request-preview" aria-label="선택한 요청">
      <h2>선택한 요청</h2>
      <dl className="kv">
        <dt>요청 번호</dt><dd className="mono">{shortRef(r.request_ref)}</dd>
        <dt>판정</dt><dd>{ACTION_LABEL[r.action]}</dd>
        <dt>목적지</dt><dd>{route(r)}</dd>
        <dt>응답 검사</dt><dd>{check ? RESULT_LABEL[check.result] : "기록 없음"}</dd>
        <dt>정책 버전</dt><dd>{r.policy_version ?? "-"}</dd>
      </dl>
      {r.codes.length > 0 && <CodeList codes={r.codes} />}
      {r.request_ref && <button type="button" className="btn" onClick={() => navigate("verdicts", r.request_ref!)}>판정 근거와 처리 단계</button>}
    </aside>
  );
}

export function VerdictsPage() {
  const [expanded, setExpanded] = useState(false);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [filter, setFilter] = useState<VerdictFilter>({ action: "", code: "", dest_id: "", path_mode: "", limit: "50" });
  const path = useMemo(() => verdictQuery(filter), [filter]);
  const state = useApi<VerdictList>(path, 3000);
  const keys = useMemo(() => (state.data ? state.data.records.map(rowKeyOf) : null), [state.data]);
  const fresh = useNewKeys(keys, 6000, path);
  const selected = state.data?.records.find((r) => rowKeyOf(r) === selectedKey) ?? state.data?.records[0];
  const set = (k: keyof VerdictFilter) => (e: { target: { value: string } }) => setFilter((f) => ({ ...f, [k]: e.target.value }));
  const codes = DICTIONARY.codes.filter((c) => c.code !== "PASS").map((c) => c.code);
  return (
    <>
      <PageHead
        title="판정 기록"
        right={<Refresh onClick={state.reload} updatedAt={state.updatedAt} loading={state.loading} />}
      />
      <div className="card">
        <form className="row" onSubmit={(e) => e.preventDefault()} aria-label="판정 기록 필터">
          <label className="field">
            결정
            <select value={filter.action} onChange={set("action")}>
              <option value="">전체</option>
              <option value="PASS">PASS 허용</option>
              <option value="BLOCK">BLOCK 차단</option>
              <option value="HOLD">HOLD 보류</option>
            </select>
          </label>
          <label className="field">
            판정 코드
            <select value={filter.code} onChange={set("code")}>
              <option value="">전체</option>
              {codes.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            경로
            <select value={filter.path_mode} onChange={set("path_mode")}>
              <option value="">전체</option>
              <option value="plain">① 평문 전송</option>
              <option value="ohttp-only">② OHTTP 단독</option>
              <option value="ohttp">③ OHTTP + 확인서</option>
              <option value="internal">내부망</option>
            </select>
          </label>
          <label className="field">
            목적지
            <input value={filter.dest_id} onChange={set("dest_id")} placeholder="ext-ai" maxLength={64} pattern="[A-Za-z0-9_-]*" />
          </label>
          <label className="field">
            건수
            <select value={filter.limit} onChange={set("limit")}>
              <option value="20">20</option>
              <option value="50">50</option>
              <option value="200">200</option>
            </select>
          </label>
        </form>
      </div>
      <Loadable state={state}>
        {(data) => (
          <>
          <div className="card">
            <ExperimentBanner
              reasons={data.records.some((r) => r.experimental || r.path_mode === "plain") ? ["실험 정책을 적용했거나 평문으로 전송한 요청이 포함돼 있습니다."] : []}
            />
            <Summary records={data.records} />
          </div>
          <div className={!expanded && selected ? "verdict-split" : ""}>
          <section className="card">
            <div className="row verdict-head">
              <h2>최근 판정</h2>
              <button className="btn" type="button" aria-pressed={expanded} onClick={() => setExpanded(!expanded)}>
                {expanded ? "요약 보기" : "세부 항목 보기"}
              </button>
            </div>
            <DataTable
              columns={expanded ? COLUMNS : SUMMARY_COLUMNS}
              rows={data.records}
              rowKey={rowKeyOf}
              selectedKey={!expanded && selected ? rowKeyOf(selected) : undefined}
              rowClassName={(r) => (fresh.has(rowKeyOf(r)) && (expanded || r !== selected) ? "row-new row-new-small" : undefined)}
              rowLabel={(r) => `요청 ${shortRef(r.request_ref)} ${expanded ? "상세 보기" : "선택"}`}
              onRowClick={(r) => {
                if (!expanded) setSelectedKey(rowKeyOf(r));
                else if (r.request_ref) navigate("verdicts", r.request_ref);
              }}
              empty="조건에 맞는 판정 기록이 없습니다."
            />
          </section>
          {!expanded && selected && <SelectedRequest record={selected} />}
          </div>
          </>
        )}
      </Loadable>
    </>
  );
}
