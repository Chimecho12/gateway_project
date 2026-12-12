// 판정 코드 배지. 코드 → 의미·통제 ID 는 판정 코드 사전 생성물에서만 읽는다(DR-SCH-10).
import { ACTION_LABEL, CONTROL_TBD, codeInfo, retiredTo, toneOfAction, toneOfCode } from "../codes";
import auditCodes from "../generated/audit_codes.json";

export function CodeBadge({ code }: { code: string }) {
  const info = codeInfo(code);
  const moved = info ? undefined : retiredTo(code);
  const title = info
    ? `${code}: ${info.meaning} / 통제 ${info.control_id} / ${info.stage} 단계 ${ACTION_LABEL[info.action] ?? info.action}`
    : moved !== undefined
      ? `${code}: 폐기된 코드${moved ? `(→ ${moved})` : ""}`
      : `${code}: 판정 코드 사전에 없는 코드`;
  return (
    <span className={`badge tone-${info ? toneOfCode(code) : "idle"}`} title={title} data-code={code} aria-label={title}>
      {code}
    </span>
  );
}

export function CodeList({ codes, empty = "없음" }: { codes: readonly string[] | null | undefined; empty?: string }) {
  if (!codes || codes.length === 0) return <span className="muted small">{empty}</span>;
  return (
    <span className="row" style={{ gap: 4 }}>
      {codes.map((c) => (
        <CodeBadge key={c} code={c} />
      ))}
    </span>
  );
}

export function ActionBadge({ action }: { action: string | null | undefined }) {
  const label = action ? (ACTION_LABEL[action] ?? action) : "-";
  return (
    <span className={`badge tone-${toneOfAction(action)}`} data-action={action ?? ""}>
      {action ?? "-"} {action ? label : ""}
    </span>
  );
}

/** 통제 ID 칸. 원문 확인 전 항목은 흐리게 '부록 1 확인 필요'로 둔다(NFR-POL-07). */
export function ControlId({ id }: { id: string | null | undefined }) {
  if (!id || id === "-") return <span className="muted">-</span>;
  if (id === CONTROL_TBD) return <span className="muted" title="원문 대조 전(NFR-POL-07)">{CONTROL_TBD}</span>;
  return <strong className="mono">{id}</strong>;
}

/** 코드마다 의미·통제 ID·근거를 한 줄씩 보인다. 판정 근거 화면에서 쓴다. */
export function CodeExplain({ codes }: { codes: readonly string[] }) {
  if (codes.length === 0) return <p className="muted small">판정 코드 없음(통과)</p>;
  return (
    <div className="table-wrap">
      <table className="data">
        <thead>
          <tr>
            <th>코드</th>
            <th>단계</th>
            <th>조치</th>
            <th>의미</th>
            <th>통제 ID</th>
            <th>근거</th>
          </tr>
        </thead>
        <tbody>
          {codes.map((c) => {
            const info = codeInfo(c);
            return (
              <tr key={c}>
                <td>
                  <CodeBadge code={c} />
                </td>
                <td>{info?.stage ?? "-"}</td>
                <td>{info ? (ACTION_LABEL[info.action] ?? info.action) : "-"}</td>
                <td>{info?.meaning ?? "사전에 없는 코드"}</td>
                <td>
                  <ControlId id={info?.control_id} />
                </td>
                <td className="small muted">{info?.basis ?? "-"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

// 사후 표본 감사 결과 코드(A-*·G-*). 실시간 판정 코드 사전과 따로인 감사 코드 사전 생성물(audit_codes.json)만 읽는다(FR-DPC-01).

interface AuditCodeInfo {
  code: string;
  scope: string;
  meaning: string;
  condition: string;
  follow_up: string;
  proposal: string | null;
}

const AUDIT_CODES = new Map<string, AuditCodeInfo>((auditCodes.codes as AuditCodeInfo[]).map((c) => [c.code, c]));
const AUDIT_TONE: Record<string, string> = {
  "A-OK": "ok",
  "G-OK": "ok",
  "A-QNT": "warn",
  "A-UNK": "warn",
  "A-EXP": "idle",
  "A-ERR": "warn",
  "A-VRF": "bad",
  "A-BND": "bad",
  "A-MDL": "bad",
  "G-ALM": "bad",
};

export function auditCodeInfo(code: string): AuditCodeInfo | undefined {
  return AUDIT_CODES.get(code);
}

/** 감사 결과의 신뢰 수준(NFR-DPS-04). L 은 기관이 스스로 증명한 결과라 악의적 운영자에 대한 암호학적 보장이 아니다. */
export const TRUST_MODE_TEXT: Record<string, string> = {
  L: "L(기관 자체 증명: 악의적 운영자에 대한 암호학적 보장이 아니다)",
};

/** 운영 전환 조건(FR-DPD-04). 모두 충족되기 전에는 trust_mode O 결과를 만들지 않는다. */
export const DP_TRANSITION_CONDITIONS: [string, string][] = [
  ["TC-DP-01", "공개 매개변수 생성(공개 의식 SRS 또는 투명 PCS)"],
  ["TC-DP-02", "증명된 출력을 읽는 수단"],
  ["TC-DP-03", "증명 도구 운영 허가"],
  ["TC-DP-04", "제공자가 증명 요청을 받는 경로"],
  ["TC-DP-05", "정수 서빙 또는 불일치 상한 u 5% 미만"],
  ["TC-DP-06", "외부 보안 감사"],
];

export function AuditCodeBadge({ code }: { code: string | null | undefined }) {
  if (!code) return <span className="muted small">-</span>;
  const info = AUDIT_CODES.get(code);
  const title = info ? `${code}: ${info.meaning} / 후속 ${info.follow_up}` : `${code}: 감사 코드 사전에 없는 코드`;
  return (
    <span className={`badge tone-${AUDIT_TONE[code] ?? "idle"}`} title={title} data-audit-code={code} aria-label={title}>
      {code} {info ? info.meaning : ""}
    </span>
  );
}
