// 실시간 관제(시연). 1초마다 pathmon 의 증분 조회(/v1/pathmon/live?since&epoch)로 바뀐 요청만 받아 맨 위에 강조한다.
// 가장 최근 요청은 단계 줄에서 지난 단계와 멈춘 단계(내용 판정·확인서·송신·반입 판정 등)를 색으로 보이고,
// 판정 코드와 한국어 설명, OHTTP 여부, 목적지 상태(정상·정지와 정지 사유), 최근 1분 요청·차단 수를 크게 보인다.
// 원문은 없다(pathmon 이 원문을 받지 않는다). 자료가 끊기면 '연결 끊김'을 맨 위에 보인다.
import { useEffect, useMemo, useRef, useState } from "react";
import { ApiError, apiGet, describeError } from "../../../shared/api";
import { useToken } from "../../../shared/auth";
import { ExperimentBanner } from "../../../shared/components/Banner";
import { CodeBadge, CodeList } from "../../../shared/components/CodeBadge";
import { DataTable } from "../../../shared/components/DataTable";
import { PageHead } from "../../../shared/components/Shell";
import { StageTrail } from "../../../shared/components/StageTrail";
import { CLAIMS } from "../../../shared/claims";
import { RESULT_LABEL, codeInfo, toneOfResult } from "../../../shared/codes";
import { fmtTime, shortRef } from "../../../shared/format";
import { approvedModelsOf } from "../../../shared/models";
import { href, navigate } from "../../../shared/router";
import { stoppedRow, traceRows } from "../../../shared/trace";
import type { ApprovalsView, LiveRequest, LiveView } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";
import { useNewKeys } from "../../../shared/useNewKeys";

export const LIVE_INTERVAL = 1000;
const LIVE_KEEP = 30;
const LIVE_TIMEOUT = 4000;

export interface LiveState {
  view: LiveView | null;
  rows: LiveRequest[];
  error: unknown;
  okAt: number | null;
  failures: number;
}

/** 증분 결과를 화면 목록에 합친다. reset 이면 처음부터, 아니면 바뀐 요청을 맨 위로 올린다(순번 내림차순). */
export function mergeLive(prev: readonly LiveRequest[], v: LiveView, keep = LIVE_KEEP): LiveRequest[] {
  if (v.reset) return v.requests.slice(0, keep);
  if (v.requests.length === 0) return prev as LiveRequest[];
  const changed = new Set(v.requests.map((r) => r.request_ref));
  return [...v.requests, ...prev.filter((r) => !changed.has(r.request_ref))].sort((a, b) => b.seq - a.seq).slice(0, keep);
}

/** 앞 요청이 끝난 뒤 interval 만큼 쉬고 다시 읽는다(요청이 겹치지 않는다). 응답이 LIVE_TIMEOUT 안에 없으면 실패로 센다. */
export function useLive(interval = LIVE_INTERVAL, keep = LIVE_KEEP): LiveState {
  const [state, setState] = useState<LiveState>({ view: null, rows: [], error: null, okAt: null, failures: 0 });
  const cursor = useRef<{ seq: number; epoch: string } | null>(null);

  useEffect(() => {
    let stopped = false;
    let timer: number | undefined;
    let ctl: AbortController | null = null;
    const tick = async () => {
      ctl = new AbortController();
      const local = ctl;
      const limit = window.setTimeout(() => local.abort(), LIVE_TIMEOUT);
      const c = cursor.current;
      const path = `/v1/pathmon/live?limit=${keep}${c ? `&since=${c.seq}&epoch=${c.epoch}` : ""}`;
      try {
        const v = await apiGet<LiveView>(path, local.signal);
        if (stopped) return;
        cursor.current = { seq: v.seq, epoch: v.epoch };
        setState((prev) => ({ view: v, rows: mergeLive(prev.rows, v, keep), error: null, okAt: Date.now(), failures: 0 }));
      } catch (e) {
        if (stopped) return;
        const err = e instanceof DOMException && e.name === "AbortError" ? new ApiError("network", 0, "응답 시간 초과") : e;
        setState((prev) => ({ ...prev, error: err, failures: prev.failures + 1 }));
      } finally {
        window.clearTimeout(limit);
        if (!stopped) timer = window.setTimeout(() => void tick(), interval);
      }
    };
    void tick();
    return () => {
      stopped = true;
      ctl?.abort();
      window.clearTimeout(timer);
    };
  }, [interval, keep]);

  return state;
}

const BY_LABEL: Record<string, string> = { auto: "자동 정지(닫는 방향)", admin: "관리자" };

function outcomeOf(r: LiveRequest): { result: string; stoppedAt: string | null } {
  const stopped = stoppedRow(traceRows(r.steps));
  return stopped ? { result: stopped.result, stoppedAt: stopped.name } : { result: r.verdict, stoppedAt: null };
}

function Tile({ label, value, tone }: { label: string; value: number | string; tone?: string }) {
  return (
    <div className={`live-tile${tone ? ` tone-${tone}` : ""}`}>
      <div className="num">{value}</div>
      <div className="label">{label}</div>
    </div>
  );
}

function Latest({ r }: { r: LiveRequest }) {
  const rows = useMemo(() => traceRows(r.steps), [r.steps]);
  const { result, stoppedAt } = outcomeOf(r);
  const reached = rows.filter((x) => x.result !== "not_reached").map((x) => x.name);
  return (
    <div className="card live-latest" data-testid="live-latest" data-ref={r.request_ref}>
      <div className="row live-latest-head">
        <span className={`badge live-verdict tone-${toneOfResult(result)}`}>{RESULT_LABEL[result] ?? result}</span>
        <span className="mono" title={r.request_ref}>
          요청 {shortRef(r.request_ref)}
        </span>
        <span className={`badge tone-${r.ohttp ? "ok" : r.transport === "plain" ? "bad" : "idle"}`}>
          {r.ohttp ? "OHTTP 캡슐" : r.transport === "plain" ? "평문(경로 ①)" : `OHTTP 아님(${r.transport ?? "-"})`}
        </span>
        <span>목적지 {r.dest_id ?? "-"}</span>
        <span title={`정책 ${r.policy_version ?? "-"}`}>승인 모델 {approvedModelsOf(r.policy_version)}</span>
        <span className="muted">{fmtTime(r.first_ts)}</span>
      </div>
      <p className="live-where">
        {stoppedAt ? (
          <>
            멈춘 단계: <strong>{stoppedAt}</strong>({RESULT_LABEL[result] ?? result}). 지난 단계: {reached.filter((n) => n !== stoppedAt).join(" → ") || "없음"}
          </>
        ) : (
          <>지난 단계: {reached.join(" → ") || "아직 없음"}</>
        )}
      </p>
      <div className="live-flow">
        <StageTrail label="가장 최근 요청의 단계" steps={rows} onSelect={() => navigate("trace", r.request_ref)} />
      </div>
      {r.codes.length ? (
        <ul className="live-codes" aria-label="판정 코드와 설명">
          {r.codes.map((c) => (
            <li key={c}>
              <CodeBadge code={c} />
              <span>{codeInfo(c)?.meaning ?? "판정 코드 사전에 없는 코드"}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">판정 코드 없음(통과)</p>
      )}
    </div>
  );
}

export function LivePage() {
  const live = useLive();
  const token = useToken();
  const approvals = useApi<ApprovalsView>(token ? "/v1/approvals" : null, 3000);
  const keys = useMemo(() => (live.view ? live.rows.map((r) => r.request_ref) : null), [live.view, live.rows]);
  const fresh = useNewKeys(keys, 8000, live.view?.epoch ?? "");
  const [, setNow] = useState(0);
  useEffect(() => {
    const id = window.setInterval(() => setNow((n) => n + 1), 1000);
    return () => window.clearInterval(id);
  }, []);
  const v = live.view;
  const latest = live.rows[0];
  const down = live.failures > 0;
  const pending = (approvals.data?.proposals ?? []).filter((p) => p.status === "pending").length;
  const ago = live.okAt ? Math.max(0, Math.round((Date.now() - live.okAt) / 1000)) : null;
  return (
    <div className="live">
      <PageHead
        title="실시간 관제"
        lead={`1초마다 새 요청만 읽어 맨 위에 보인다. ${CLAIMS.noRaw}`}
        right={
          <div className="small muted live-status" data-testid="live-status">
            {down ? "수신 실패" : v ? `수신 중 · 순번 ${v.seq}` : "연결 중…"}
            {live.okAt ? ` · 마지막 수신 ${new Date(live.okAt).toLocaleTimeString("ko-KR", { hour12: false })}` : ""}
          </div>
        }
      />
      {down ? (
        <div className="banner banner-error banner-down" role="alert" data-testid="live-down">
          <strong>연결 끊김</strong>
          <span>
            관제 자료를 {ago !== null ? `${ago}초째` : "처음부터"} 받지 못하고 있다({describeError(live.error)}). 화면의 숫자는 마지막으로 받은 값이다. 관제 수신이 멈춘 것이며 판정
            경로와는 무관하다.
          </span>
        </div>
      ) : null}
      {v ? <ExperimentBanner reasons={v.transport_mode === "plain_allowed" ? ["평문 허용(경로 ① 비교 실험용, transport.mode = plain_allowed)"] : []} /> : null}
      <div className="live-top">
        <Tile label="최근 1분 요청" value={v ? v.minute.requests : "-"} />
        <Tile label="최근 1분 차단" value={v ? v.minute.block : "-"} tone={v && v.minute.block ? "bad" : undefined} />
        <Tile label="최근 1분 보류" value={v ? v.minute.hold : "-"} tone={v && v.minute.hold ? "warn" : undefined} />
        <div className="live-tile live-dests" data-testid="live-dests">
          {(v?.destinations ?? []).map((d) => (
            <div key={d.dest_id} className="live-dest">
              <span className="mono">{d.dest_id}</span>
              <span className={`badge tone-${d.status === "suspended" ? "bad" : d.status === "active" ? "ok" : "idle"}`}>
                {d.status === "suspended" ? "정지" : d.status === "active" ? "정상" : "미상"}
              </span>
              {d.status === "suspended" ? (
                <span className="small">
                  {d.reason_code ? <CodeBadge code={d.reason_code} /> : null} {d.reason_code ? (codeInfo(d.reason_code)?.meaning ?? d.reason_code) : "사유 없음"}
                  {d.by ? ` · ${BY_LABEL[d.by] ?? d.by}` : ""}
                  {d.at ? ` · ${fmtTime(d.at)}` : ""}
                </span>
              ) : null}
            </div>
          ))}
          {v && v.destinations.length === 0 ? <span className="muted small">목적지 없음</span> : null}
          {token ? (
            <a href={href("risk")} className="small" data-testid="live-approvals">
              재개 승인 대기 목록{approvals.data ? ` (${pending}건)` : ""}
            </a>
          ) : null}
          <div className="label">
            목적지 상태{v ? ` · 정책 ${v.policy_version} · 승인 모델 ${approvedModelsOf(v.policy_version)}` : ""}
          </div>
        </div>
      </div>
      {latest ? <Latest r={latest} /> : <div className="card muted">{v ? "pathmon 이 받은 요청이 아직 없다. 업무 단말 화면에서 질문을 보낸다." : "불러오는 중…"}</div>}
      <div className="card">
        <h2>최근 요청(새 요청이 맨 위)</h2>
        <DataTable
          rows={live.rows}
          rowKey={(r) => r.request_ref}
          rowClassName={(r) => (fresh.has(r.request_ref) ? "row-new" : undefined)}
          onRowClick={(r) => navigate("trace", r.request_ref)}
          rowLabel={(r) => `요청 ${shortRef(r.request_ref)} 추적`}
          empty="요청 없음"
          columns={[
            { key: "t", header: "시각", render: (r) => fmtTime(r.first_ts) },
            { key: "r", header: "요청", render: (r) => <span className="mono">{shortRef(r.request_ref)}</span> },
            {
              key: "v",
              header: "판정",
              render: (r) => {
                const o = outcomeOf(r);
                return <span className={`badge tone-${toneOfResult(o.result)}`}>{RESULT_LABEL[o.result] ?? o.result}</span>;
              },
            },
            { key: "s", header: "멈춘 단계", render: (r) => outcomeOf(r).stoppedAt ?? "-" },
            { key: "c", header: "코드", render: (r) => <CodeList codes={r.codes} empty="-" /> },
            { key: "o", header: "OHTTP", render: (r) => (r.ohttp ? "예" : "아니오") },
            { key: "d", header: "목적지", render: (r) => r.dest_id ?? "-" },
            {
              key: "m",
              header: "정책 판의 승인 모델",
              render: (r) => <span title={`정책 ${r.policy_version ?? "-"}`}>{approvedModelsOf(r.policy_version)}</span>,
            },
          ]}
        />
      </div>
    </div>
  );
}
