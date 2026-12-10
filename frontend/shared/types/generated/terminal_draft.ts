/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/terminal_draft.schema.json (urn:n2sf:control:terminal-draft:1)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 단말 제어 초안 요약 판 1(FR-OPS-05, FR-ICN-04) / control 의 단말 제어 초안 목록·상세가 돌려주는 요약(backend.control.terminal_drafts). 초안 하나는 단말 하나에 고정 동작 하나다. 상태: pending(승인 대기) → approved(작성자와 다른 관리자 승인, 승인서 서명) → deployed(관리 PC 가 서명·배포한 단말 정책을 control 이 적재). rejected(거절), expired(승인서 유효기간 지남), corrupt(초안 파일이 기록 사슬의 해시와 다름). origin advisor 는 격리 제안에서 만든 초안이다. 행위자는 HMAC 참조값만, 단말은 terminal_ref 만 둔다
 */
export interface TerminalDraft {
  draft_version: "1";
  draft_id: string;
  status: "pending" | "approved" | "rejected" | "expired" | "deployed" | "corrupt";
  created_at: number;
  author_ref: string;
  origin: "dashboard" | "tool" | "advisor";
  action: "allow" | "isolate" | "release" | "end_session" | "refresh_list" | "notice" | "revoke_cert";
  terminal_ref: string;
  notice: string | null;
  reason: string;
  base_issue: number;
  /**
   * 승인한 단말 정책 내용의 해시. 승인 전에는 null
   */
  draft_hash: string | null;
  approver_ref: string | null;
  decided_at: number | null;
  decision_reason: string | null;
  expires_at: number | null;
  deployed_issue: number | null;
}

export const TerminalDraftSchemaId = "urn:n2sf:control:terminal-draft:1" as const;
