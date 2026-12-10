/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/terminal_policy.schema.json (urn:n2sf:terminal:policy:1)
 * 다시 만들기: cd frontend && npm run gen
 */

export type Hex64 = string;

/**
 * 서명 단말 정책 판 1(FR-OPS-05, FR-ICN-04·07, IF-API-02) / 단말 제어 정책. 정책 묶음과 같은 관리 PC 정책 서명 열쇠로 서명하지만 용도(typ)가 다르다(n2sf-terminal-policy, 정책 묶음과 서로 바꿔 쓸 수 없다). 대시보드(control)는 초안과 2인 승인(승인서 typ n2sf-terminal-approval)까지만 하고, 서명·배포는 관리 PC 도구(lab.tools.policy terminal-sign)가 승인된 초안만 받아 한다(결정 4 와 같은 흐름). 에이전트는 업무망 에이전트 수신의 GET /agent/policy 로 가져가 서명·발행 번호(낮은 번호 거부)·유효기간(지난 정책 거부)·프로필 해시를 확인한 뒤 적용한다. core 와 에이전트 수신은 같은 파일을 읽어 격리·인증서 폐기·세션 종료를 직접 집행한다. 단말은 기관 HMAC 참조값(terminal_ref)으로만 가리킨다(단말 ID 원값 없음). 동작은 고정 집합(허용·격리·해제·세션 종료·목록 갱신·공지·인증서 폐기)뿐이다.
 */
export interface TerminalPolicy {
  typ: "n2sf-terminal-policy";
  terminal_policy_version: "1";
  /**
   * 단조 증가 발행 번호. 받는 쪽(core·에이전트 수신·control·에이전트)은 받은 번호보다 낮은 정책을 받지 않는다(롤백 거부)
   */
  issue: number;
  issued_at: number;
  /**
   * 이 시각이 지난 정책은 에이전트가 새로 받지 않는다(동결 공격 완화, TUF expires 관례). 관리 PC 도구 기본 30일
   */
  expires_at: number;
  profiles: {
    base: Profile;
    isolate: Profile;
  };
  /**
   * 격리 제안(IsolationAdvisor, FR-ICN-04): 한 단말에서 window_seconds 안에 codes 판정이 threshold 건 이상이면 관리 대시보드가 격리를 제안한다(자동 적용 없음). 문서에 수치가 없어 시작값 3건·600초(코디네이터 기본값)
   */
  advisor: {
    threshold: number;
    window_seconds: number;
    /**
     * @minItems 1
     */
    codes: ["B-RSK" | "D-COV" | "B-AUT", ...("B-RSK" | "D-COV" | "B-AUT")[]];
  };
  /**
   * @maxItems 1000
   */
  terminals: Entry[];
  /**
   * 2인 승인 근거(terminal_approval 스키마). 없으면 기준 판(provision)
   */
  approval?: {
    [k: string]: unknown | undefined;
  };
  sig: {
    key_id: string;
    value: string;
  };
}
export interface Profile {
  profile_id: string;
  /**
   * config/terminal 의 프로필 템플릿(자리표시자가 든 규칙 줄)의 규칙 해시(terminal_state.rules_digest)
   */
  rules_sha256: string;
}
export interface Entry {
  terminal_ref: Hex64;
  /**
   * isolated 면 core 가 B-DEV 로 막고 에이전트는 격리 프로필을 건다
   */
  state: "allowed" | "isolated";
  /**
   * 이 항목을 마지막으로 바꾼 동작(고정 집합)
   */
  action: "allow" | "isolate" | "release" | "end_session" | "refresh_list" | "notice" | "revoke_cert";
  /**
   * 승인 시각(control 시계)
   */
  at: number;
  draft_id: string | null;
  /**
   * 세션 종료: 이 시각 전에 발급된 토큰은 core 가 B-AUT 로 막는다
   */
  sessions_not_before: number | null;
  /**
   * 단말 공지(에이전트 상태에 보인다). 판정 기록·텔레메트리에는 넣지 않는다
   */
  notice: string | null;
  /**
   * 인증서 폐기: core 는 B-AUT, 에이전트 수신은 보고를 받지 않는다, 에이전트는 격리 프로필. 되돌릴 수 없다(새 인증서를 발급한다)
   */
  cert_revoked: boolean;
  /**
   * 목록 갱신: 값이 바뀌면 에이전트가 적용기에 다시 걸기(resync)를 요청한다(이름 풀이 다시, 변조 상태 해소)
   */
  refresh: string | null;
}

export const TerminalPolicySchemaId = "urn:n2sf:terminal:policy:1" as const;
