/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/policy_approval.schema.json (urn:n2sf:policy:approval:1)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 정책 초안 승인서 판 1(GOV-POL-01, INV-POL-01, FR-OPS-03) / control 이 작성자와 다른 관리자의 승인을 받은 정책 초안에 승인 전용 열쇠(POL-APPROVE-01, control 만 가짐)로 서명한 승인서. 관리 PC 도구(lab.tools.policy)는 이 승인서의 서명·작성자 ≠ 승인자·초안 해시·유효기간·한 번만 쓰기를 확인한 뒤에만 정책 서명 열쇠로 묶음을 서명하고, 서명한 묶음의 approval 칸에 승인서를 그대로 넣는다(결정 4). 행위자는 HMAC 참조값만 둔다
 */
export interface PolicyApproval {
  typ: "n2sf-policy-approval";
  approval_version: "1";
  draft_id: string;
  /**
   * 승인한 초안 내용(묶음에서 issue·approval·sig 를 뺀 객체)의 JCS SHA-256
   */
  draft_hash: string;
  /**
   * 초안을 만들 때 control 이 적재하고 있던 묶음의 발행 번호
   */
  base_issue: number;
  base_policy_version: string;
  policy_version: string;
  author_ref: string;
  approver_ref: string;
  approved_at: number;
  /**
   * 이 시각이 지나면 관리 PC 도구가 서명하지 않는다
   */
  expires_at: number;
  sig: {
    key_id: string;
    value: string;
  };
}

export const PolicyApprovalSchemaId = "urn:n2sf:policy:approval:1" as const;
