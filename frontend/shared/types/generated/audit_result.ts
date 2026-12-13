/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/audit_result.schema.json (urn:n2sf:audit:result:1)
 * 다시 만들기: cd frontend && npm run gen
 */

export type Hex64 = string;

/**
 * 감사 결과 1판(IF-DP-08) / 팀 PC 가 쓰고 AUDIT-RESULT-01 로 서명한다(sig 칸은 이 스키마 밖, 서명 대상은 sig 를 뺀 JCS). 게이트웨이는 bundle_sha256(내보낸 봉투의 JCS 해시)·vk_sha256 을 대조한다. 집계(aggregate)는 팀 PC 값을 받지 않고 게이트웨이가 셈한다. 원문·토큰 열은 담지 않는다.
 */
export interface AuditResult {
  result_version: "1";
  sample_id: string;
  request_ref: Hex64;
  dp_reg_id: string;
  code: "A-OK" | "A-QNT" | "A-MDL" | "A-UNK" | "A-VRF" | "A-BND" | "A-ERR";
  trust_mode: "L";
  aux_check: null | {
    label: "보조";
    equal: boolean;
    settings_sha256: Hex64;
  };
  proof_sha256: Hex64 | null;
  vk_sha256: Hex64 | null;
  verify_exit: number | null;
  prove_sec: number | null;
  verify_sec: number | null;
  peak_rss_mib: number | null;
  first_divergence: number | null;
  match_len: number | null;
  baseline_id: string | null;
  bundle_sha256: Hex64;
  tool: {
    deepprove_commit: string;
    dptools_sha256: string;
  };
  produced_at: string;
}

export const AuditResultSchemaId = "urn:n2sf:audit:result:1" as const;
