/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/terminal_approval.schema.json (urn:n2sf:terminal:approval:1)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 단말 제어 초안 승인서 판 1(FR-OPS-05, GOV-POL-01, INV-POL-01) / control 이 작성자와 다른 관리자의 승인을 받은 단말 제어 초안에 승인 전용 열쇠(POL-APPROVE-01, control 만 가짐)로 서명한 승인서. 용도(typ)가 정책 묶음 승인서(n2sf-policy-approval)와 달라 서로 바꿔 쓸 수 없다. 관리 PC 도구는 서명·작성자 ≠ 승인자·초안 내용 해시·바탕 발행 번호·유효기간·한 번만 쓰기를 확인한 뒤에만 단말 정책에 서명하고 그 approval 칸에 그대로 넣는다. 행위자는 HMAC 참조값만 둔다
 */
export interface TerminalApproval {
  typ: "n2sf-terminal-approval";
  approval_version: "1";
  draft_id: string;
  /**
   * 승인한 단말 정책 내용(정책에서 issue·issued_at·expires_at·approval·sig 를 뺀 객체)의 JCS SHA-256
   */
  draft_hash: string;
  /**
   * 승인할 때 control 이 적재하고 있던 단말 정책의 발행 번호
   */
  base_issue: number;
  action: "allow" | "isolate" | "release" | "end_session" | "refresh_list" | "notice" | "revoke_cert";
  terminal_ref: string;
  author_ref: string;
  approver_ref: string;
  approved_at: number;
  expires_at: number;
  sig: {
    key_id: string;
    value: string;
  };
}

export const TerminalApprovalSchemaId = "urn:n2sf:terminal:approval:1" as const;
