// 판정 기록 상세. 9단계 결과를 줄로 보이고, 단계를 고르면 그 단계의 근거(해시·규칙 ID·버전)를 연다. 원문 없음.
import { type ReactNode, useState } from "react";
import { ErrorBanner, ExperimentBanner, experimentReasons } from "../../../shared/components/Banner";
import { ActionBadge, AuditCodeBadge, CodeExplain, CodeList, TRUST_MODE_TEXT } from "../../../shared/components/CodeBadge";
import { GradeMark } from "../../../shared/components/GradeMark";
import { PageHead } from "../../../shared/components/Shell";
import { StageTrail } from "../../../shared/components/StageTrail";
import { KeyValues, Loadable } from "../../../shared/components/Status";
import { STAGE_NAMES, stageEvidence } from "../../../shared/components/VerdictEvidence";
import { CLAIMS } from "../../../shared/claims";
import { fmtTime, shortRef } from "../../../shared/format";
import { href } from "../../../shared/router";
import type { AuditAttachment, VerdictRecord } from "../../../shared/types/api";
import { useApi } from "../../../shared/useApi";

export const HEX64 = /^[0-9a-f]{64}$/;

/** 처음 열 단계: 코드가 붙은 첫 단계, 없으면 DLP. */
export function firstInteresting(r: VerdictRecord): string {
  return r.stages.find((s) => s.codes.length > 0 || s.result === "block" || s.result === "hold" || s.result === "error")?.stage ?? "dlp";
}

/** 고른 단계 근거에 이미 보인 코드를 뺀 나머지(같은 표를 두 번 그리지 않는다). */
const SCAN_LABEL: Record<string, string> = { no_result: "결과 없음", clean: "이상 없음", flagged: "검출" };

/** 판 3 칸(반입 라벨, 반입 검사 결과, 참조값 키 ID). 판 1·2 기록에는 없으므로 보이지 않는다. */
export function v3Rows(r: VerdictRecord): [string, ReactNode][] {
  if (r.record_version !== "3") return [];
  const label = r.response_label;
  const scan = r.inbound_scan;
  return [
    ["기록 판", "3"],
    ["참조값 키 ID", <span className="mono">{r.ref_kid ?? "-"}</span>],
    [
      "반입 라벨",
      label ? (
        <span data-testid="detail-label">
          <GradeMark grade={label.grade} /> 요청 등급 상속(하향 금지) · 세션 하한 {label.floor_before} → {label.floor_after}
        </span>
      ) : (
        "전달하지 않음"
      ),
    ],
    [
      "반입 검사(CDS·백신)",
      scan ? `${SCAN_LABEL[scan.status] ?? scan.status}${scan.source ? ` · ${scan.source}` : ""}${scan.detail ? ` (${scan.detail})` : ""}` : "-",
    ],
  ];
}

/** 사후 표본 감사 첨부(FR-LOG-09). 판정 기록 행은 그대로이고 읽기 API 가 붙인다. trust_mode L = 기관 자체 증명(NFR-DPS-04). */
export function auditRows(a: AuditAttachment): [string, ReactNode][] {
  const agg = a.aggregate;
  const secs = (v: number | null | undefined) => (v == null ? "-" : `${v}초`);
  return [
    ["감사 결과", <AuditCodeBadge code={a.code} />],
    ["신뢰 모드", <span data-testid="audit-trust">{TRUST_MODE_TEXT[a.trust_mode] ?? a.trust_mode}</span>],
    ["표본", <span className="mono">{a.sample_id}</span>],
    ["등록 ID", <span className="mono">{a.dp_reg_id}</span>],
    ["증명 해시", <span className="mono">{shortRef(a.proof_sha256 ?? null, 16)}</span>],
    ["검증 키 해시", <span className="mono">{shortRef(a.vk_sha256 ?? null, 16)}</span>],
    ["검증 종료 코드", a.verify_exit == null ? "-" : String(a.verify_exit)],
    ["증명·검증 시간", `${secs(a.prove_sec)} · ${secs(a.verify_sec)}`],
    ["첫 불일치 위치", a.first_divergence == null ? "없음" : `${a.first_divergence}번째 토큰`],
    ["기준선", <span className="mono">{a.baseline_id ?? "-"}</span>],
    [
      "최근 n건 집계",
      <span data-testid="audit-aggregate">
        {agg.verdict ? <AuditCodeBadge code={agg.verdict} /> : "기준선 없음"} 불일치 {agg.mismatches}/{agg.n}
        {agg.m_star != null ? ` (경보 임계 m* ${agg.m_star})` : ""}
      </span>,
    ],
  ];
}

export function otherCodes(r: VerdictRecord, stage: string): string[] {
  const shown = new Set(r.stages.find((s) => s.stage === stage)?.codes ?? []);
  return r.codes.filter((c) => !shown.has(c));
}

export function VerdictDetail({ requestRef }: { requestRef: string }) {
  const valid = HEX64.test(requestRef);
  const state = useApi<VerdictRecord>(valid ? `/v1/verdicts/${requestRef}` : null);
  const [stage, setStage] = useState<string | null>(null);
  return (
    <>
      <PageHead title="판정 기록 상세" lead={<a href={href("verdicts")}>판정 기록 목록으로</a>} />
      {!valid ? <ErrorBanner message="요청 참조값은 64자리 16진수다." /> : null}
      {valid ? (
        <Loadable state={state}>
          {(r) => {
            const current = stage ?? firstInteresting(r);
            return (
              <>
                <ExperimentBanner reasons={experimentReasons({ experimental: r.experimental, path_mode: r.path_mode })} />
                <div className="card">
                  <div className="row" style={{ justifyContent: "space-between" }}>
                    <div className="row">
                      <ActionBadge action={r.action} />
                      <CodeList codes={r.codes} empty="코드 없음" />
                      <GradeMark grade={r.aggregate_grade} />
                    </div>
                    <span className="small muted">{fmtTime(r.ts)}</span>
                  </div>
                  <div style={{ marginTop: 12 }}>
                    <KeyValues
                      items={[
                        ["요청 참조값(HMAC)", <span className="mono">{r.request_ref ?? "-"}</span>],
                        ["경로", r.path_mode ?? "-"],
                        ["목적지", r.dest_id ?? "-"],
                        ["policy_version", <span className="mono">{r.policy_version ?? "-"}</span>],
                        ["scope_version", <span className="mono">{r.scope_version ?? "-"}</span>],
                        ["defaults_used", `${r.defaults_used.length}칸`],
                        ["확인서 해시", <span className="mono">{shortRef(r.cert_hash, 16)}</span>],
                        ["처리 증거 해시", <span className="mono">{shortRef(r.evidence_hash, 16)}</span>],
                        ...v3Rows(r),
                      ]}
                    />
                  </div>
                </div>
                {r.audit ? (
                  <div className="card" data-testid="audit-card">
                    <h2>사후 표본 감사</h2>
                    <KeyValues items={auditRows(r.audit as unknown as AuditAttachment)} />
                    <p className="small muted">실시간 판정과 따로 정하는 감사 결과다(판정 코드는 바뀌지 않는다). 정지는 제안만 하고 사람이 결정한다.</p>
                  </div>
                ) : null}
                <div className="card">
                  <h2>단계 결과</h2>
                  <StageTrail
                    label="판정 단계"
                    steps={r.stages.map((s) => ({ key: s.stage, name: STAGE_NAMES[s.stage] ?? s.stage, result: s.result, codes: s.codes }))}
                    selected={current}
                    onSelect={setStage}
                  />
                </div>
                <div className="grid-2">
                  <div className="card">
                    <h2>판정 근거: {STAGE_NAMES[current] ?? current}</h2>
                    {stageEvidence(r, current)}
                  </div>
                  <div className="card">
                    <h2>다른 단계의 코드 · 통제 ID</h2>
                    {otherCodes(r, current).length > 0 ? (
                      <CodeExplain codes={otherCodes(r, current)} />
                    ) : (
                      <p className="small muted">이 요청의 코드는 모두 고른 단계의 근거에 있다.</p>
                    )}
                    <p className="small muted">{CLAIMS.mapping}</p>
                  </div>
                </div>
              </>
            );
          }}
        </Loadable>
      ) : null}
    </>
  );
}
