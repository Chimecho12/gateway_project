/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/admin_audit_row.schema.json (urn:n2sf:common:admin-audit-row:1)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 관리 조작·조회 기록 한 행 판 1(FR-LOG-08, GOV-PRV-02) / 추가 전용 HMAC 사슬(backend.common.audit_trail). mac = HMAC(키 kid, 'n2sf-trail:1:' + mac 을 뺀 행의 JCS). prev 는 앞 행의 mac(첫 행은 0 64개). 행위자는 HMAC 참조값만 두고 원문·sub·토큰·열쇠는 두지 않는다
 */
export interface AdminAuditRow {
  trail_version: "1";
  seq: number;
  ts: number;
  kind: string;
  kid: string;
  prev: string;
  mac: string;
  actor_ref?: string | null;
  policy_version?: string | null;
  [k: string]: unknown | undefined;
}

export const AdminAuditRowSchemaId = "urn:n2sf:common:admin-audit-row:1" as const;
