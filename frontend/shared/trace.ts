// 텔레메트리 단계(TraceStep)를 화면 단계로 묶는다. 요청 추적과 실시간 관제가 같은 묶음을 쓴다.
// 인증 → 단말 상태 → 형식 → DLP(내용 판정) → 확인서 → 송신(egress_sent·egress_failed 포함) → 반입 판정 → 전달.
import type { TrailStep } from "./components/StageTrail";
import type { TraceStep } from "./types/api";

export const DISPLAY: { key: string; name: string; stages: string[] }[] = [
  { key: "auth", name: "인증", stages: ["auth"] },
  { key: "posture", name: "단말 상태", stages: ["posture"] },
  { key: "format", name: "형식", stages: ["format"] },
  { key: "dlp", name: "DLP", stages: ["dlp"] },
  { key: "certificate", name: "확인서", stages: ["certificate"] },
  { key: "send", name: "송신", stages: ["send", "egress_sent", "egress_failed"] },
  { key: "import", name: "반입 판정", stages: ["import"] },
  { key: "deliver", name: "전달", stages: ["deliver"] },
];

export interface TraceRow extends TrailStep {
  steps: TraceStep[];
}

const STOP = new Set(["block", "hold", "error"]);

/** 텔레메트리 단계들을 화면 단계로 묶는다. 이벤트가 없는 단계는 '도달 안 함'이다. */
export function traceRows(steps: readonly TraceStep[]): TraceRow[] {
  return DISPLAY.map((d) => {
    const mine = steps.filter((s) => d.stages.includes(s.stage));
    const codes = [...new Set(mine.flatMap((s) => s.codes))];
    const result = mine.length === 0 ? "not_reached" : mine.some((s) => s.verdict === "block") ? "block" : (mine[mine.length - 1]?.verdict ?? "unknown");
    const extra: string[] = [];
    if (d.key === "send") {
      const s = mine.find((x) => x.key_id !== null || x.relay_id) ?? mine[0];
      if (s?.transport) extra.push(`경로 ${s.transport}`);
      if (s?.key_id !== null && s?.key_id !== undefined) extra.push(`key_id ${s.key_id}`);
      if (s?.relay_id) extra.push(`릴레이 ${s.relay_id}`);
      const resp = mine.find((x) => x.resp_kind)?.resp_kind;
      if (resp) extra.push(`응답 ${resp}`);
    }
    return { key: d.key, name: d.name, result, codes, extra, steps: mine };
  });
}

/** 판정 근거로 먼저 열 단계: 코드가 붙었거나 멈춘 첫 단계, 없으면 마지막으로 닿은 단계. */
export function firstStage(rows: readonly TraceRow[]): string {
  return (
    rows.find((r) => r.codes.length > 0 || STOP.has(r.result))?.key ??
    [...rows].reverse().find((r) => r.result !== "not_reached")?.key ??
    "dlp"
  );
}

/** 요청이 멈춘 단계(차단·보류·오류). 끝까지 갔으면 null. */
export function stoppedRow(rows: readonly TraceRow[]): TraceRow | null {
  return rows.find((r) => STOP.has(r.result)) ?? null;
}
