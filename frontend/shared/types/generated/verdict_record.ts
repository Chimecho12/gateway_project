/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/verdict_record.schema.json (urn:n2sf:gateway:verdict-record:3)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 판정 기록 v3(FR-LOG-03~06, FR-VER-09·10, GOV-PRV-01, IF-API-06) / core 가 요청마다 한 건을 경계 VM 저장소(감사 위치)에 남기고 GET /v1/verdicts 로 읽기 전용 제공한다. 요청 원문, 응답 원문, 탐지된 값, 사용자 sub·단말 ID·요청 ID 원값은 넣지 않는다. 판 1·2 기록도 그대로 읽는다.
 */
export type VerdictRecord = {
  record_version: "1" | "2" | "3";
  ts: number;
  request_ref: Hex64 | null;
  user_ref: Hex64 | null;
  terminal_ref: Hex64 | null;
  role: string | null;
  path_mode: ("plain" | "ohttp-only" | "ohttp" | "internal") | null;
  /**
   * 경로 ② 처럼 실험 정책으로 단계를 끈 요청이면 true(화면 배너 표시)
   */
  experimental: boolean;
  /**
   * 요청 시점 단말 상태(FR-ICN-01, 단말 상태 등록부 기준). 판 3 의 같은 칸을 단말 사슬이 채운다: 허용·미확인·시한 초과·격리. 1단계에서 막히면 unknown
   */
  posture: "unknown" | "allowed" | "isolated" | "stale";
  stages: {
    stage: "auth" | "posture" | "format" | "dlp" | "certificate" | "send" | "import" | "deliver" | "record";
    result: "pass" | "block" | "hold" | "skipped" | "unknown" | "error" | "not_reached";
    codes: string[];
    latency_ms: number;
    note: string | null;
  }[];
  action: "PASS" | "BLOCK" | "HOLD";
  codes: string[];
  controls: {
    code: string;
    control_id: string;
  }[];
  aggregate_grade: ("O" | "S" | "C") | null;
  dest_id: string | null;
  policy_version: string | null;
  scope_version: string | null;
  defaults_used: string[];
  cert_hash: Hex64 | null;
  evidence_hash: Hex64 | null;
  /**
   * 단계 근거(해시·코드·등급·규칙 ID). 자유 문장 없음.
   */
  detail: {
    manifest_hash?: string;
    session_floor?: string;
    components?: {
      cid: string;
      kind: string;
      grade: "O" | "S" | "C" | null;
      basis_kind: string;
      basis_hash: Hex64;
      rule_ids?: string[];
    }[];
    label_mismatches?: unknown[];
    upgrades?: unknown[];
    unresolved?: unknown[];
    coverage?: {
      [k: string]: unknown | undefined;
    };
    evidence?: {
      [k: string]: unknown | undefined;
    };
    dlp?: {
      [k: string]: unknown | undefined;
    };
    import?: {
      [k: string]: unknown | undefined;
    };
    error?: string;
    reason?: string;
    /**
     * SDPN 동적 할당(등급·단말 신뢰도·결정·사유 코드, 원문 없음)
     */
    sdpn?: {
      [k: string]: unknown | undefined;
    };
    response_threat?: {
      rule_id: string;
      category: string;
    }[];
  };
  /**
   * request_ref·user_ref·terminal_ref 를 만든 기관 HMAC 키 ID(GOV-PRV-01). 키를 바꾼 뒤에는 이 키 ID 의 옛 키로 대조한다
   */
  ref_kid?: string;
  /**
   * 반입 라벨(FR-VER-09). 전달한 응답에 붙인 요청 등급(하향 금지)과 근거. 전달하지 않았으면 null
   */
  response_label?: null | {
    grade: "O" | "S" | "C";
    basis: "inherit_request";
    turn_ref: Hex64;
    floor_before: "O" | "S" | "C";
    floor_after: "O" | "S" | "C";
  };
  /**
   * 기존 반입 검사(CDS·백신) 결과를 받는 자리(FR-VER-10). 게이트웨이는 응답 내용을 판정하지 않고 결과만 기록한다. 장애·미연결이면 no_result
   */
  inbound_scan?: {
    status: "no_result" | "clean" | "flagged";
    source: string | null;
    result_ref: string | null;
    detail?: "scanner_error" | "not_delivered";
  };
  /**
   * 사후 표본 감사 결과를 붙이는 자리(FR-LOG-09). 저장하는 행은 늘 비어 있고(null), 읽기 API 가 감사 첨부(audit_attachment.schema.json)를 붙여 낸다
   */
  audit?: {
    [k: string]: unknown | undefined;
  } | null;
};
export type Hex64 = string;

export const VerdictRecordSchemaId = "urn:n2sf:gateway:verdict-record:3" as const;
