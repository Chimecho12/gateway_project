/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/audit_bundle.schema.json (urn:n2sf:audit:bundle:1)
 * 다시 만들기: cd frontend && npm run gen
 */

export type Hex64 = string;

/**
 * 감사 묶음 1판(IF-DP-02) / 게이트웨이가 결속을 확인한 뒤 만들어 AUDIT-EXPORT-01 로 서명하고(봉투 {bundle, sig}) age 로 암호화해 팀 PC 로 보낸다. request_id 원값 대신 request_ref. window = len(input_ids) + gen.max_new_tokens(EOS 로 일찍 멈춰도 같다). recipient_fps 는 서명 범위 안의 수신자 문맥(age 공개키마다 SHA-256)이라, 받은 팀 PC 는 자기 공개키가 있는지 보고 다른 곳으로 다시 암호화해 넘긴 묶음을 거부한다.
 */
export interface AuditBundle {
  bundle_version: "1";
  /**
   * @minItems 1
   */
  recipient_fps: [Hex64, ...Hex64[]];
  sample_id: string;
  request_ref: Hex64;
  dp_reg_id: string;
  vk_sha256: Hex64 | null;
  capacity: number;
  trailing: "none" | "gemma";
  evidence: {
    xcert_hash: Hex64;
    request_digest: Hex64;
    response_digest: Hex64;
    model_id: string;
    model_hash: Hex64;
    node_kid: string;
    processed_at: number;
    evidence_hash: Hex64;
  };
  model_input: string;
  /**
   * @minItems 1
   */
  input_ids: [number, ...number[]];
  output_ids: number[];
  gen: {
    max_new_tokens: number;
    ignore_eos: false;
    finish_reason: "stop" | "length";
    temperature: 0;
  };
  window: number;
  expires_at: string;
  exported_at: number;
}

export const AuditBundleSchemaId = "urn:n2sf:audit:bundle:1" as const;
