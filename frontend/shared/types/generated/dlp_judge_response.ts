/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/dlp_judge_response.schema.json (urn:n2sf:dlp:judge-response:1.1)
 * 다시 만들기: cd frontend && npm run gen
 */

export type Hex64 = string;
export type Grade = "O" | "S" | "C";
export type RuleId = string;

/**
 * dlp-svc 판정 응답(DR-SCH-02, contract 1.1) / 판정만 담고 본문을 돌려주지 않는다. 일치한 원문·탐지된 값은 어디에도 넣지 않는다. findings_digest 는 dlp 의 기관 HMAC 하위 키로 만든 값이다. 게이트웨이는 flags 와 reasons 를 판정 코드 사전의 고정 표로만 코드로 옮긴다.
 */
export interface DlpJudgeResponse {
  contract_version: "1.1";
  request_ref: Hex64;
  verdict: "PASS" | "HOLD" | "BLOCK";
  reason: "NONE" | "UNLABELED" | "GRADE_OVER_CEILING" | "ADVISORY" | "RISK";
  reasons: ("UNLABELED" | "GRADE_OVER_CEILING" | "ADVISORY" | "RISK")[];
  aggregate_grade: Grade;
  components: {
    cid: string;
    grade: Grade | null;
    label_grade: Grade | null;
    claimed_grade: Grade;
    basis_kind: "slot_type" | "registry" | "ledger" | "author" | "unresolved" | "unlabeled";
    flags: (
      | "LABEL_BELOW"
      | "FINGERPRINT_RAISED"
      | "RULE_RAISED"
      | "RULE_ABOVE_LABEL"
      | "REGISTRY_RECLASSIFY"
      | "DEFAULT_GRADE"
      | "OTHER_SESSION"
    )[];
    rule_ids: RuleId[];
  }[];
  /**
   * 탐지 건별 요약. 규칙 ID·등급·강도만 있고 일치 원문은 없다.
   */
  findings: {
    cid: string;
    rule_id: RuleId;
    strength: "decisive" | "advisory" | "block";
    grade: Grade | null;
    ho: number | null;
  }[];
  /**
   * findings 에 나온 규칙의 이름과 법적 연결 사슬(규칙 정의, 원문 아님)
   */
  rules: {
    [k: string]:
      | {
          title: string;
          tier: string;
          item: string;
          legal_chain: string[];
        }
      | undefined;
  };
  upgrades: {
    cid: string;
    from: Grade;
    to: Grade;
    doc_ids: string[];
  }[];
  findings_digest: Hex64;
  defaults_used: string[];
  scope_version: string;
  engines: {
    engine_id: string;
    baseline: string;
    fingerprint: string;
    risk: string;
    /**
     * 설치된 판 번호 또는 absent(없으면 기준집 PII 패턴이 같은 칸을 맡는다)
     */
    presidio: string;
  };
  latency_ms: number;
}

export const DlpJudgeResponseSchemaId = "urn:n2sf:dlp:judge-response:1.1" as const;
