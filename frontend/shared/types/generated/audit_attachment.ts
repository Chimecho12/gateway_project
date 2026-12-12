/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/audit_attachment.schema.json (urn:n2sf:audit:attachment:1)
 * 다시 만들기: cd frontend && npm run gen
 */

export type Hex64 = string;

/**
 * 판정 기록 감사 첨부(FR-LOG-09) / 게이트웨이 봉인 종류 audit-result. 판정 기록 행은 바꾸지 않고 읽기 API 가 audit 칸에 최근 첨부를 붙인다. trust_mode L(기관 자체 증명, 악의적 운영자에 대한 암호학적 보장이 아니다). aggregate 는 같은 등록 항목의 최근 window_n 건(대조한 표본)으로 게이트웨이가 셈한다. 원문·토큰 열·request_id 원값 없음.
 */
export interface AuditAttachment {
  request_ref: Hex64;
  sample_id: string;
  dp_reg_id: string;
  dest_id: string;
  code: "A-OK" | "A-QNT" | "A-MDL" | "A-UNK" | "A-VRF" | "A-BND" | "A-ERR" | "A-EXP";
  trust_mode: "L";
  proof_sha256?: Hex64 | null;
  vk_sha256?: Hex64 | null;
  verify_exit?: number | null;
  prove_sec?: number | null;
  verify_sec?: number | null;
  first_divergence?: number | null;
  match_len?: number | null;
  baseline_id?: string | null;
  aux_check?: null | {
    label: "보조";
    equal: boolean;
    settings_sha256: Hex64;
  };
  aggregate: {
    n: number;
    mismatches: number;
    m_star: number | null;
    verdict: "G-OK" | "G-ALM" | null;
  };
  attached_at: number;
  result_sha256?: Hex64 | null;
}

export const AuditAttachmentSchemaId = "urn:n2sf:audit:attachment:1" as const;
