// 범위표 현황(FR-OPS-08)과 정책 판 이력(GOV-POL-02).
//  - 범위표: 칸별 상태(filled·default·fixed·na)·적용·임계·근거, 상태별 칸 수, 운영 중 묶음과의 판·해시 대조,
//    기본값 칸으로 판정된 건수(core 판정 기록 색인 집계. core 에 닿지 않으면 건수 없이 표만).
//  - 판 이력: control 이 적재한 판마다 서명 묶음·범위표를 보존한다. 판정 기록의 policy_version·scope_version 으로 그때 기준을 찾는다.
import { DataTable } from "../../../shared/components/DataTable";
import { KeyValues, Loadable, Refresh } from "../../../shared/components/Status";
import { fmtTime, shortRef } from "../../../shared/format";
import type { DlpScopeView, PolicyVersionRow, PolicyVersions } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";

type Cell = DlpScopeView["cells"][number];

export const CELL_STATUS: Record<Cell["status"], { tone: string; label: string }> = {
  filled: { tone: "ok", label: "기관 기입" },
  default: { tone: "warn", label: "기본값" },
  fixed: { tone: "info", label: "고정" },
  na: { tone: "idle", label: "해당 없음" },
};

function Match({ ok, label }: { ok: boolean | null; label: string }) {
  if (ok === null) return <span className="badge tone-idle">{label}: 묶음에 해시 없음(판 4·5)</span>;
  return <span className={`badge tone-${ok ? "ok" : "bad"}`}>{label}: {ok ? "일치" : "불일치"}</span>;
}

export function ScopeStatus() {
  const state = useApi<DlpScopeView>("/admin/dlp-scope", 30000);
  return (
    <div className="card">
      <div className="row" style={{ justifyContent: "space-between" }}>
        <h2>검사 범위표 현황</h2>
        <Refresh onClick={state.reload} updatedAt={state.updatedAt} loading={state.loading} />
      </div>
      <Loadable state={state}>
        {(s) => {
          const titles = new Map(s.items.map((i) => [i.item, i.title]));
          return (
            <>
              <div className="row">
                <Match ok={s.matches.version} label="범위표 판" />
                <Match ok={s.matches.sha256} label="범위표 해시" />
              </div>
              <KeyValues
                items={[
                  ["범위표 판", <span className="mono">{s.scope_version}</span>],
                  ["범위표 해시", <span className="mono" title={s.scope_sha256}>{shortRef(s.scope_sha256, 16)}</span>],
                  ["승인", s.approved_by ?? "-"],
                  ["칸 수", `빈칸 ${s.counts.blank}(기입 ${s.counts.filled} · 기본값 ${s.counts.default}) · 고정 ${s.counts.fixed} · 해당 없음 ${s.counts.na}`],
                  [
                    "기본값 칸으로 판정",
                    s.usage ? (
                      <span data-testid="defaults-used">
                        판정 {s.usage.records}건 중 {s.usage.with_defaults}건
                      </span>
                    ) : (
                      <span className="muted">core 판정 기록 색인에 닿지 않아 건수 없음</span>
                    ),
                  ],
                ]}
              />
              <DataTable<Cell>
                rows={s.cells}
                rowKey={(c) => `${c.item}/${c.target}`}
                columns={[
                  { key: "i", header: "항목", render: (c) => <span title={c.item}>{titles.get(c.item) || c.item}</span> },
                  { key: "t", header: "대상", render: (c) => <span className="mono small">{c.target}</span> },
                  {
                    key: "s",
                    header: "상태",
                    render: (c) => <span className={`badge tone-${CELL_STATUS[c.status]?.tone ?? "idle"}`}>{CELL_STATUS[c.status]?.label ?? c.status}</span>,
                  },
                  { key: "a", header: "적용", render: (c) => <span className="mono small">{c.apply}</span> },
                  { key: "h", header: "임계", render: (c) => (c.threshold ?? "-") },
                  { key: "b", header: "근거", render: (c) => <span className="small">{c.basis}</span> },
                  { key: "u", header: "기본값 판정", render: (c) => (c.status === "default" ? (c.defaults_used ?? "-") : "") },
                ]}
              />
            </>
          );
        }}
      </Loadable>
    </div>
  );
}

export function PolicyVersionsCard() {
  const state = useApi<PolicyVersions>("/admin/policy/versions", 30000);
  return (
    <div className="card">
      <div className="row" style={{ justifyContent: "space-between" }}>
        <h2>정책 판 이력</h2>
        <Refresh onClick={state.reload} updatedAt={state.updatedAt} loading={state.loading} />
      </div>
      <p className="small">
        control 이 적재한 판마다 서명 묶음과 그때 범위표를 보존한다. 판정 기록의 정책 판·범위표 판으로 그 당시 기준을 다시 찾을 수 있다(GOV-POL-02).
      </p>
      <Loadable state={state}>
        {(v) => (
          <DataTable<PolicyVersionRow>
            rows={v.versions}
            rowKey={(r) => String(r.issue)}
            empty="적재 기록 없음"
            columns={[
              { key: "i", header: "발행 번호", render: (r) => <strong>{r.issue}</strong> },
              { key: "pv", header: "정책 판", render: (r) => <span className="mono small">{r.policy_version ?? "-"}</span> },
              { key: "bv", header: "묶음 판", render: (r) => r.bundle_version ?? "-" },
              { key: "d", header: "초안", render: (r) => <span className="mono">{r.draft_id ?? "기준 판"}</span> },
              {
                key: "p",
                header: "작성자 → 승인자",
                render: (r) => (r.author_ref ? <span className="mono small">{`${r.author_ref} → ${r.approver_ref ?? "-"}`}</span> : "-"),
              },
              { key: "s", header: "범위표", render: (r) => <span className="mono small" title={r.scope_sha256 ?? ""}>{`${r.scope_version ?? "-"} ${shortRef(r.scope_sha256, 8)}`}</span> },
              {
                key: "k",
                header: "보존",
                render: (r) => <span className={`badge tone-${r.archived && r.scope_archived ? "ok" : "warn"}`}>{r.archived && r.scope_archived ? "묶음·범위표" : r.archived ? "묶음만" : "없음"}</span>,
              },
              { key: "t", header: "적재", render: (r) => <span className="small">{fmtTime(r.loaded_at)}</span> },
            ]}
          />
        )}
      </Loadable>
    </div>
  );
}
