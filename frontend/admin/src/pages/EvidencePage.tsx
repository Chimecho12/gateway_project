// 증적 내보내기(FR-LOG-07, FR-OPS-01, IF-UI-02). 통제 항목별 판정 건수 판정 건수·확인 상태·최근 사례(request_ref·시각·기록 위치)를
// 보고 JSON·CSV 로 내려받는다. 묶음은 판정 기록 색인만으로 만들며 원문·탐지 값·식별자 원값은 없다.
// 미리 보기와 내려받기는 모두 control 의 조작·조회 기록에 남는다(GOV-PRV-02). 그래서 자동으로 다시 읽지 않는다.
import { useState } from "react";
import { ErrorBanner } from "../../../shared/components/Banner";
import { CodeList } from "../../../shared/components/CodeBadge";
import { DataTable } from "../../../shared/components/DataTable";
import { PageHead } from "../../../shared/components/Shell";
import { KeyValues } from "../../../shared/components/Status";
import { ApiError, apiDownload, apiGet, describeError, saveDownload } from "../../../shared/api";
import { countsText, fmtTime, shortRef } from "../../../shared/format";
import type { EvidenceExport } from "../../../shared/types/api";

type Control = EvidenceExport["controls"][number];

const PERIODS: { id: string; label: string; seconds: number | null }[] = [
  { id: "all", label: "전체", seconds: null },
  { id: "1h", label: "최근 1시간", seconds: 3600 },
  { id: "24h", label: "최근 24시간", seconds: 86400 },
  { id: "7d", label: "최근 7일", seconds: 7 * 86400 },
];

export function exportPath(format: "json" | "csv", period: string, now = Date.now()): string {
  const p = PERIODS.find((x) => x.id === period);
  const since = p?.seconds ? `&since=${Math.floor(now / 1000) - p.seconds}` : "";
  return `/v1/evidence/export?format=${format}&recent=5${since}`;
}

export function EvidencePage() {
  const [period, setPeriod] = useState("all");
  const [data, setData] = useState<EvidenceExport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<string | null>(null);

  const preview = async () => {
    setBusy(true);
    setError(null);
    try {
      setData(await apiGet<EvidenceExport>(exportPath("json", period)));
    } catch (e) {
      setError(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  const download = async (format: "json" | "csv") => {
    setBusy(true);
    setError(null);
    try {
      const d = await apiDownload(exportPath(format, period));
      saveDownload(d);
      setSaved(`다운로드 완료 · ${d.filename}${d.sha256 ? ` · 파일 SHA-256 ${shortRef(d.sha256, 16)}` : ""}`);
    } catch (e) {
      setError(e instanceof ApiError ? describeError(e) : "파일을 내려받지 못했습니다.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHead title="검증 자료 내보내기" />
      <div className="card">
        <div className="row" role="group" aria-label="내보내기">
          <label>
            기간{" "}
            <select value={period} onChange={(e) => setPeriod(e.target.value)} aria-label="기간">
              {PERIODS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          </label>
          <button type="button" className="btn" disabled={busy} onClick={() => void preview()}>
            미리 보기
          </button>
          <button type="button" className="btn" disabled={busy} onClick={() => void download("json")}>
            JSON 내려받기
          </button>
          <button type="button" className="btn" disabled={busy} onClick={() => void download("csv")}>
            CSV 내려받기
          </button>
        </div>
        {saved ? (
          <p className="muted small" data-testid="export-saved">
            {saved}
          </p>
        ) : null}
      </div>
      {error ? <ErrorBanner message={error} /> : null}
      {data ? (
        <>
          <div className="card">
            <h2>내보낼 판정 기록 요약</h2>
            <KeyValues
              items={[
                ["만든 시각", fmtTime(data.generated_at)],
                ["판정 기록 수", String(data.records)],
                ["정책 판", <span className="mono">{data.policy_version}</span>],
                ["판정 기록 판", data.record_version ?? "-"],
                ["묶음 해시(digest)", <span className="mono" data-testid="export-digest">{shortRef(data.digest, 16)}</span>],
              ]}
            />
          </div>
          <div className="card">
            <h2>통제 항목별 판정 건수</h2>
            <DataTable<Control>
              rows={data.controls}
              rowKey={(c) => c.control_id}
              caption="통제 항목별 판정 건수 판정 건수"
              columns={[
                { key: "id", header: "통제 ID", render: (c) => <strong>{c.control_id}</strong> },
                {
                  key: "confirmed",
                  header: "확인 상태",
                  render: (c) => <span className={`badge tone-${c.confirmed ? "ok" : "warn"}`}>{c.confirmed ? "통제 기준 원문 확인 완료" : "부록 1 확인 필요"}</span>,
                },
                { key: "count", header: "건수", render: (c) => c.count },
                { key: "actions", header: "처리별", render: (c) => countsText(c.by_action) },
                { key: "codes", header: "코드", render: (c) => <CodeList codes={Object.keys(c.by_code)} /> },
                {
                  key: "recent",
                  header: "최근 사례(request_ref · 위치)",
                  render: (c) =>
                    c.recent.length ? (
                      <ul className="evidence-recent">
                        {c.recent.map((r) => (
                          <li key={`${r.request_ref}-${r.ts}`} className="mono small">
                            {shortRef(r.request_ref)} · {fmtTime(r.ts)} · {r.location ?? "-"}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <span className="muted">{c.location ?? "-"}</span>
                    ),
                },
              ]}
            />
          </div>
        </>
      ) : null}
    </>
  );
}
