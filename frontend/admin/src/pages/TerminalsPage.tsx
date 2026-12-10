// 단말 상태 목록(FR-OPS-01, IF-UI-02, IF-API-03). 업무망 에이전트 수신이 쓴 단말 상태 등록부를 control 이 읽어
// core 와 같은 판단(허용·미확인·시한 초과·격리)으로 보인다. 단말은 참조값(HMAC)만 보이고 단말 ID 원값·인증서 지문은 없다.
// 이 화면을 여는 것도 조회 기록(terminal_view)에 남으므로 자동으로 다시 읽지 않는다. 격리·해제 조작은 묶음 4b 에서 더한다.
import { DataTable } from "../../../shared/components/DataTable";
import { PageHead } from "../../../shared/components/Shell";
import { KeyValues, Loadable, Refresh } from "../../../shared/components/Status";
import { fmtTime, shortRef } from "../../../shared/format";
import type { TerminalRow, TerminalState, TerminalsView } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";

export const STATE_LABEL: Record<TerminalState, string> = {
  allowed: "허용",
  unknown: "미확인",
  stale: "시한 초과",
  isolated: "격리",
};
const STATE_TONE: Record<TerminalState, string> = { allowed: "ok", unknown: "bad", stale: "warn", isolated: "bad" };
export const REASON_LABEL: Record<string, string> = {
  ok: "정상 보고",
  no_report: "보고 없음",
  heartbeat_timeout: "heartbeat 시한 초과",
  rules_mismatch: "방화벽 규칙이 기준 프로필과 다름",
  self_check: "에이전트 자체 점검 실패",
  cert_mismatch: "다른 인증서의 보고",
  registry_error: "등록부 읽기 오류",
};

export function stateText(r: Pick<TerminalRow, "state" | "reason">): string {
  return `${STATE_LABEL[r.state] ?? r.state} · ${REASON_LABEL[r.reason] ?? r.reason}`;
}

export function TerminalsPage() {
  const state = useApi<TerminalsView>("/v1/terminals");
  return (
    <>
      <PageHead
        title="단말"
        lead="단말 에이전트(UEM 모사)의 상태 보고와 core 판단. 허용이 아닌 단말의 요청은 B-DEV 로 막힌다(서명 정책 terminals.enforce)."
        right={<Refresh onClick={state.reload} updatedAt={state.updatedAt} loading={state.loading} />}
      />
      <Loadable state={state}>
        {(v) => (
          <>
            <div className="card">
              <h2>서명 정책(terminals)</h2>
              <KeyValues
                items={[
                  [
                    "강제",
                    <span className={`badge tone-${v.settings.enforce ? "ok" : "warn"}`} data-testid="terminal-enforce">
                      {v.settings.enforce ? "켬(허용이 아니면 B-DEV)" : "끔(기록만)"}
                    </span>,
                  ],
                  ["heartbeat 시한", `${v.settings.heartbeat_ttl_seconds}초`],
                  ["보고 주기", `${v.settings.report_interval_seconds}초`],
                  ["기준 프로필", <span className="mono">{`${v.settings.profile_id ?? "-"} ${shortRef(v.settings.rules_sha256)}`}</span>],
                  [
                    "상태별",
                    <span data-testid="terminal-counts">
                      {(Object.keys(STATE_LABEL) as TerminalState[]).map((k) => `${STATE_LABEL[k]} ${v.counts[k] ?? 0}`).join(" · ")}
                    </span>,
                  ],
                ]}
              />
            </div>
            <div className="card">
              <DataTable<TerminalRow>
                rows={v.terminals}
                rowKey={(r) => r.terminal_ref}
                caption="단말 상태(허용이 아닌 단말 먼저)"
                empty="보고한 단말 없음"
                columns={[
                  { key: "ref", header: "단말 참조값", render: (r) => <span className="mono">{shortRef(r.terminal_ref)}</span> },
                  {
                    key: "state",
                    header: "상태",
                    render: (r) => (
                      <span className={`badge tone-${STATE_TONE[r.state] ?? "bad"}`} data-testid={`terminal-state-${r.terminal_ref.slice(0, 12)}`}>
                        {stateText(r)}
                      </span>
                    ),
                  },
                  { key: "last", header: "마지막 보고", render: (r) => `${fmtTime(r.received_at)} (${Math.round(r.age_seconds)}초 전)` },
                  { key: "rules", header: "규칙 해시", render: (r) => (r.rules_match ? "일치" : "불일치") },
                  { key: "self", header: "자체 점검", render: (r) => r.self_check },
                  { key: "agent", header: "에이전트", render: (r) => <span className="small">{`${r.collector} ${r.agent_version} · 보고 ${r.seq}`}</span> },
                  { key: "os", header: "운영체제", render: (r) => <span className="small">{r.os}</span> },
                ]}
              />
              <p className="small">{v.note}</p>
            </div>
            <div className="banner banner-later" role="note" data-testid="terminals-next">
              <strong>다음 묶음(4b)</strong>
              <span>격리·격리 해제, 인증서 폐기, B-AUT 반복 단말 격리 제안, 서명 단말 정책 배포</span>
            </div>
          </>
        )}
      </Loadable>
    </>
  );
}
