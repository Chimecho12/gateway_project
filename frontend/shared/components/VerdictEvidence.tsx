// 판정 근거 패널은 단계별 해시·코드·등급·규칙 ID·버전을 표시한다.
import type { ReactNode } from "react";
import type { VerdictRecord } from "../types/generated";
import { RESULT_LABEL } from "../codes";
import { fmtMs, shortRef } from "../format";
import { CodeExplain, CodeList } from "./CodeBadge";
import { GradeMark } from "./GradeMark";
import { KeyValues } from "./Status";

export const STAGE_NAMES: Record<string, string> = {
  auth: "인증",
  posture: "단말 상태",
  format: "형식",
  dlp: "DLP 내용 판정",
  certificate: "확인서",
  send: "송신",
  import: "반입 판정",
  deliver: "전달",
  record: "기록",
};

type Detail = VerdictRecord["detail"];

function obj(v: unknown): Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function list(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function str(v: unknown): string {
  if (v === null || v === undefined) return "-";
  if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") return String(v);
  return JSON.stringify(v);
}

function ids(v: unknown): ReactNode {
  const xs = list(v).map(str);
  return xs.length ? <span className="mono">{xs.join(", ")}</span> : <span className="muted">없음</span>;
}

function dlpBlock(r: VerdictRecord, d: Detail): ReactNode {
  const dlp = obj(d.dlp);
  const ev = obj(d.evidence);
  const engines = obj(dlp.engines);
  const comps = Array.isArray(d.components) ? d.components.filter((component) => component && typeof component === "object") : [];
  return (
    <>
      <KeyValues
        items={[
          ["요청 등급", <GradeMark grade={r.aggregate_grade} />],
          ["dlp 판정", str(dlp.verdict)],
          ["사유", dlp.reason === "NONE" ? "없음" : ids(dlp.reasons)],
          ["결정 규칙", ids(ev.decisive_rules)],
          ["경보 규칙", ids(ev.advisory_rules)],
          ["위험 규칙", ids(ev.risk_rules)],
          ["엔진", <span className="mono">{str(engines.engine_id ?? ev.engine_id)}</span>],
          ["기준집 / 문장 지문 / 위험 규칙", [engines.baseline, engines.fingerprint, engines.risk].map(str).join(" / ")],
          ["Presidio", str(engines.presidio)],
          ["탐지 요약 해시", <span className="mono">{shortRef(str(dlp.findings_digest), 16)}</span>],
          ["판정 진술 해시", <span className="mono">{shortRef(str(ev.statement_digest), 16)}</span>],
          ["범위표 판", r.scope_version ?? "-"],
          ["dlp 지연", fmtMs(typeof dlp.latency_ms === "number" ? dlp.latency_ms : null)],
        ]}
      />
      <h3>기본값으로 판정된 칸(defaults_used)</h3>
      {r.defaults_used.length ? (
        <p className="small">
          기관이 채우지 않아 시험 기본값(부록 10 괄호 값)으로 판정한 범위표 칸 {r.defaults_used.length}개:{" "}
          <span className="mono" data-testid="defaults-used">
            {r.defaults_used.join(", ")}
          </span>
        </p>
      ) : (
        <p className="small muted">기본값으로 판정한 칸 없음</p>
      )}
      <h3>구성요소 등급</h3>
      {comps.length ? (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>구성요소</th>
                <th>종류</th>
                <th>등급</th>
                <th>근거 종류</th>
                <th>근거 해시</th>
                <th>규칙 ID</th>
              </tr>
            </thead>
            <tbody>
              {comps.map((c) => (
                <tr key={str(c.cid)}>
                  <td className="mono">{str(c.cid)}</td>
                  <td>{str(c.kind)}</td>
                  <td>
                    <GradeMark grade={typeof c.grade === "string" ? c.grade : null} />
                  </td>
                  <td>{str(c.basis_kind)}</td>
                  <td className="mono">{shortRef(str(c.basis_hash), 16)}</td>
                  <td>{ids(c.rule_ids)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="small muted">구성요소 근거 없음</p>
      )}
      <KeyValues
        items={[
          ["표지 불일치", ids(d.label_mismatches)],
          ["등급 상향", ids(d.upgrades)],
          ["읽지 못한 라벨", ids(d.unresolved)],
          ["세션 하한", str(d.session_floor)],
        ]}
      />
    </>
  );
}

function importBlock(r: VerdictRecord, d: Detail): ReactNode {
  const imp = obj(d.import);
  return (
    <KeyValues
      items={[
        ["결과", imp.ok === true ? "통과" : imp.ok === false ? "차단" : "-"],
        ["실패 단계(1~6)", str(imp.step)],
        ["코드", str(imp.code)],
        ["설명", str(imp.detail)],
        ["증거 서명 노드 키", <span className="mono">{str(imp.node_kid)}</span>],
        ["모델", <span className="mono">{str(imp.model_id)}</span>],
        ["처리 증거 해시", <span className="mono">{shortRef(r.evidence_hash, 16)}</span>],
        ["확인서 해시", <span className="mono">{shortRef(r.cert_hash, 16)}</span>],
        ["대조 지연", fmtMs(typeof imp.latency_ms === "number" ? imp.latency_ms : null)],
      ]}
    />
  );
}

export function stageEvidence(r: VerdictRecord, stage: string): ReactNode {
  const d = r.detail;
  const st = r.stages.find((s) => s.stage === stage);
  const head: [string, ReactNode][] = [
    ["단계 결과", st ? (RESULT_LABEL[st.result] ?? st.result) : "기록 없음"],
    ["코드", <CodeList codes={st?.codes ?? []} />],
    ["비고", st?.note ?? "-"],
    ["지연", fmtMs(st?.latency_ms)],
  ];
  let body: ReactNode = null;
  switch (stage) {
    case "auth":
      body = <KeyValues items={[["역할", r.role ?? "-"], ["사용자 참조값(HMAC)", <span className="mono">{shortRef(r.user_ref, 16)}</span>]]} />;
      break;
    case "posture":
      body = <KeyValues items={[["단말 상태", r.posture], ["단말 제공 참조값(HMAC)", <span className="mono">{shortRef(r.terminal_ref, 16)}</span>]]} />;
      break;
    case "format": {
      const cov = obj(d.coverage);
      body = (
        <KeyValues
          items={[
            ["매니페스트 해시", <span className="mono">{shortRef(str(d.manifest_hash), 16)}</span>],
            ["완전 피복", str(cov.covered)],
            ["첫 불일치 위치", str(cov.first_diff_index)],
          ]}
        />
      );
      break;
    }
    case "dlp":
      body = dlpBlock(r, d);
      break;
    case "certificate":
    case "send":
      body = (
        <KeyValues
          items={[
            ["경로", r.path_mode ?? "-"],
            ["목적지", r.dest_id ?? "-"],
            ["확인서 해시", <span className="mono">{shortRef(r.cert_hash, 16)}</span>],
            ["정책 판", r.policy_version ?? "-"],
          ]}
        />
      );
      break;
    case "import":
      body = importBlock(r, d);
      break;
    default:
      body = d.error || d.reason ? <KeyValues items={[["오류", str(d.error)], ["사유", str(d.reason)]]} /> : null;
  }
  return (
    <div data-testid={`evidence-${stage}`}>
      <KeyValues items={head} />
      {body ? <div style={{ marginTop: 8 }}>{body}</div> : null}
      {st && st.codes.length ? (
        <>
          <h3>코드 · 통제 ID</h3>
          <CodeExplain codes={st.codes} />
        </>
      ) : null}
    </div>
  );
}
