/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/terminal_record.schema.json (urn:n2sf:terminal:record:2)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 단말 상태 등록부 항목(TerminalRegistry, FR-ICN-01·02) / 에이전트 수신이 보고를 받을 때마다 단말마다 한 파일(<terminal_ref>.json)로 원자적으로 바꿔 쓰는 마지막 상태. core 는 요청마다 이 파일을 읽어 서명 정책(terminals: 강제 여부, heartbeat 시한, 기대 규칙 해시)으로 허용·미확인·시한 초과를 판단하고(2단계 posture, B-DEV), control 의 /admin/terminals 가 목록으로 보인다. 단말 ID 원값은 없고 기관 HMAC 참조값(terminal_ref, 키 ID ref_kid)만 있다. cert_sha256 은 보고에 쓴 단말 인증서의 지문으로, 요청 인증서와 같은지 맞대 보는 데만 쓰고 화면·기록에는 내지 않는다. 판 2(D5): 에이전트가 적용한 서명 단말 정책의 발행 번호(policy_issue), 적용한 프로필(applied_profile: base 또는 isolate), 집행 방식(enforcer: nft = 적용기가 nftables 로 건 것을 확인, sim = 적용기 없이 모의, none = 확인 못 함)을 더했다. 판 1 항목도 그대로 읽는다(새 칸 없음).
 */
export interface TerminalRecord {
  record_version: "1" | "2";
  terminal_ref: string;
  ref_kid: string;
  /**
   * 수신 쪽(gw) 시계의 받은 시각(heartbeat)
   */
  received_at: number;
  seq: number;
  /**
   * 받은 보고 본문(JCS)의 SHA-256
   */
  report_sha256: string;
  rules_sha256: string | null;
  rule_count: number;
  profile_id: string | null;
  self_check: "COMPLIANT" | "NONCOMPLIANT";
  agent_version: string;
  collector: string;
  os: string;
  cert_sha256: string;
  /**
   * 판 2: 에이전트가 확인·적용한 서명 단말 정책 발행 번호(없으면 null)
   */
  policy_issue?: number | null;
  /**
   * 판 2: 에이전트가 건 방화벽 프로필
   */
  applied_profile?: "base" | "isolate" | null;
  /**
   * 판 2: nft(적용기가 nftables 로 건 것을 확인), sim(적용기 없는 모의), none(적용기 상태를 확인하지 못함)
   */
  enforcer?: "nft" | "sim" | "none" | null;
}

export const TerminalRecordSchemaId = "urn:n2sf:terminal:record:2" as const;
