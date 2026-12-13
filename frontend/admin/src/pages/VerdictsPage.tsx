// 판정 기록 화면(FR-OPS-01, FR-LOG-06). 요청별 결정·코드·통제 ID·버전·기본값 칸 수를 보이고, 행을 누르면 상세로 간다.
import { useMemo, useState } from "react";
import { ExperimentBanner } from "../../../shared/components/Banner";
import { ActionBadge, CodeList } from "../../../shared/components/CodeBadge";
import { DataTable, type Column } from "../../../shared/components/DataTable";
import { GradeMark } from "../../../shared/components/GradeMark";
import { PageHead } from "../../../shared/components/Shell";
import { Loadable, Refresh } from "../../../shared/components/Status";
import { CLAIMS } from "../../../shared/claims";
import { DICTIONARY } from "../../../shared/codes";
import { fmtTime, shortRef } from "../../../shared/format";
import { navigate } from "../../../shared/router";
import type { VerdictList, VerdictRecord } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";
import { useNewKeys } from "../../../shared/useNewKeys";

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
  { key: "pv", header: "정책 판", render: (r) => <span className="small mono">{r.policy_version ?? "-"}</span> },
  { key: "sv", header: "범위표 판", render: (r) => <span className="small mono">{r.scope_version ?? "-"}</span> },
  { key: "defaults", header: "기본값 칸", render: (r) => r.defaults_used.length },
];

export function VerdictsPage() {
  const [filter, setFilter] = useState<VerdictFilter>({ action: "", code: "", dest_id: "", path_mode: "", limit: "50" });
  const path = useMemo(() => verdictQuery(filter), [filter]);
  const state = useApi<VerdictList>(path, 3000);
  const keys = useMemo(() => (state.data ? state.data.records.map(rowKeyOf) : null), [state.data]);
  const fresh = useNewKeys(keys, 6000, path);
  const set = (k: keyof VerdictFilter) => (e: { target: { value: string } }) => setFilter((f) => ({ ...f, [k]: e.target.value }));
  const codes = DICTIONARY.codes.filter((c) => c.code !== "PASS").map((c) => c.code);
  return (
    <>
      <PageHead
        title="판정 기록"
        lead={`요청마다 단계 결과·판정 코드·통제 ID·근거·policy_version·scope_version·defaults_used 를 보인다. ${CLAIMS.noRaw}`}
        right={<Refresh onClick={state.reload} updatedAt={state.updatedAt} loading={state.loading} />}
      />
      <div className="card">
        <form className="row" onSubmit={(e) => e.preventDefault()} aria-label="판정 기록 거르기">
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
              <option value="plain">① plain</option>
              <option value="ohttp-only">② ohttp-only</option>
              <option value="ohttp">③ ohttp</option>
              <option value="internal">internal</option>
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
          <div className="card">
            <ExperimentBanner
              reasons={data.records.some((r) => r.experimental || r.path_mode === "plain") ? ["목록에 실험 정책 요청(경로 ② 또는 경로 ① 평문)이 섞여 있다"] : []}
            />
            <p className="small muted">{data.count}건(최신순)</p>
            <DataTable
              columns={COLUMNS}
              rows={data.records}
              rowKey={rowKeyOf}
              rowClassName={(r) => (fresh.has(rowKeyOf(r)) ? "row-new row-new-small" : undefined)}
              rowLabel={(r) => `요청 ${shortRef(r.request_ref)} 상세 보기`}
              onRowClick={(r) => {
                if (r.request_ref) navigate("verdicts", r.request_ref);
              }}
              empty="조건에 맞는 판정 기록이 없다"
            />
          </div>
        )}
      </Loadable>
    </>
  );
}
