// 단계 줄(인증 → 상태 → DLP → 확인서 → 송신 → 반입 판정 → 전달). 단계를 누르면 그 단계의 판정 근거를 연다.
import { RESULT_LABEL, toneOfResult } from "../codes";

export interface TrailStep {
  key: string;
  name: string;
  result: string;
  codes: string[];
  extra?: string[];
}

export interface StageTrailProps {
  steps: readonly TrailStep[];
  selected?: string | null;
  onSelect?: (key: string) => void;
  label: string;
}

export function StageTrail({ steps, selected, onSelect, label }: StageTrailProps) {
  return (
    <ol className="trail" aria-label={label}>
      {steps.map((s) => (
        <li key={s.key}>
          <button
            type="button"
            className={`step tone-${toneOfResult(s.result)}`}
            aria-pressed={selected === s.key}
            data-stage={s.key}
            onClick={() => onSelect?.(s.key)}
          >
            <span className="step-name">{s.name}</span>
            <span className="step-result">
              {RESULT_LABEL[s.result] ?? s.result}
              {s.codes.length ? ` · ${s.codes.join(", ")}` : ""}
            </span>
            {(s.extra ?? []).map((x) => (
              <span className="step-result muted" key={x}>
                {x}
              </span>
            ))}
          </button>
        </li>
      ))}
    </ol>
  );
}
