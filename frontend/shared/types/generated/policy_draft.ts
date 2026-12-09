/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/policy_draft.schema.json (urn:n2sf:control:policy-draft:1)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 정책 초안 요약 판 1(FR-OPS-03, GOV-POL-01·02) / control 의 정책 초안 목록·상세가 돌려주는 요약(backend.control.policy_drafts). 상태: pending(스키마 검증 통과, 승인 대기) → approved(작성자와 다른 관리자 승인, 승인서 서명) → deployed(관리 PC 가 서명·배포한 묶음을 control 이 적재) → superseded(새 판 적재). rejected(거절), expired(승인서 유효기간 지남), load_rejected(그 초안으로 서명했다는 묶음이 서명·형식 검증에서 거부됨, 이전 정책 유지), corrupt(초안 파일이 기록 사슬의 해시와 다름). 변경점(changes)은 이전 판(초안을 만들 때 적재된 판)과의 차이이며 값은 짧게 줄인 JSON 문자열이다. 행위자는 HMAC 참조값만 둔다
 */
export interface PolicyDraft {
  draft_version: "1";
  draft_id: string;
  status: "pending" | "approved" | "rejected" | "expired" | "deployed" | "superseded" | "load_rejected" | "corrupt";
  created_at: number;
  author_ref: string;
  /**
   * dashboard = 관리 대시보드, tool = 관리 PC 도구(실험 판·시험 스크립트), proposal = 경로 관제 제안(핀 갱신 등)에서 불러옴
   */
  origin: "dashboard" | "tool" | "proposal";
  proposal_id?: number | null;
  reason: string;
  base_issue: number;
  base_policy_version: string;
  policy_version: string;
  scope_version: string;
  proposed_hash: string;
  /**
   * 승인으로 근거 칸(승인자)을 채운 최종 내용의 해시. 승인 전에는 null
   */
  draft_hash?: string | null;
  /**
   * @maxItems 200
   */
  changes: {
    path: string;
    change: "added" | "removed" | "changed";
    before: string | null;
    after: string | null;
  }[];
  changes_total: number;
  approver_ref?: string | null;
  decided_at?: number | null;
  decision_reason?: string | null;
  expires_at?: number | null;
  approval_key_id?: string | null;
  deployed_issue?: number | null;
  loaded_at?: number | null;
}

export const PolicyDraftSchemaId = "urn:n2sf:control:policy-draft:1" as const;
