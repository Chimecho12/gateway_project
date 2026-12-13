/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/verdict_record.schema.json (urn:n2sf:gateway:verdict-record:2)
 * 다시 만들기: cd frontend && npm run gen
 */

export type Hex64 = string;

/**
 * 판정 기록 v2(FR-LOG-03~06, IF-API-06) / core 가 요청마다 한 건을 경계 VM 저장소(감사 위치)에 남기고 GET /v1/verdicts 로 읽기 전용 제공한다. 요청 원문, 탐지된 값, 사용자 sub·단말 ID·요청 ID 원값은 넣지 않는다.
 */
export interface VerdictRecord {
  record_version: "1" | "2";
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
  posture: "unknown";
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
  };
}

export const VerdictRecordSchemaId = "urn:n2sf:gateway:verdict-record:2" as const;
