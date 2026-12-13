// 판정 코드 배지. 코드 → 의미·통제 ID 는 판정 코드 사전 생성물에서만 읽는다(DR-SCH-10).
import { ACTION_LABEL, CONTROL_TBD, codeInfo, retiredTo, toneOfAction, toneOfCode } from "../codes";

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
