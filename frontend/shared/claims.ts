// 화면 문구의 주장 수위(NFR-POL-06). 효과를 말하는 문장은 여기 것만 쓴다.
// 금지 표현 목록은 claims_banned.json 하나다(그대로 찾는 문구 + 변형 정규식, R2-M6).
// tests/generated.test.ts 가 화면 소스에서, testkit/scenarios/test_frontend.py(UI07)가 문서·화면 전체에서 찾는다(이 파일·목록 파일은 제외).
import banned from "./claims_banned.json";

export const CLAIMS = {
  ohttpScope: "기본 정책은 외부 AI 송신에 OHTTP 를 요구한다. 평문·OHTTP 단독 경로는 서명된 실험 정책과 실험자 역할을 요구한다.",
  ohttpEffect:
    "O01 라이브는 기관 한 곳(N=1)의 필드 관측이다. 1판에서 ③이 미충족인 결과를 확인한 뒤 기관 식별 정의를 조정해 같은 기록이 2판에서 충족으로 바뀌었다.",
  attribution:
    "조건 C1~C4의 단일 프로세스 실험에서 합성 기관 두 곳이 같은 모의 시계로 번갈아 보냈다. 값 정확 일치 빈도표와 무작위 동률 해소를 사용한 O2 귀속 정확도는 우연 수준에 가까웠다. 시각·크기·순서·내용을 이용한 귀속은 실험 범위 밖이다. O1은 별도 실험 노드에서 측정했다.",
  anonymitySet:
    "조건 C1~C4에서 같은 공용 경계 키를 쓰는 승인 기관 수가 익명 집합 N이다. N이 작으면 후보 집합이 작고 N=1이면 기관을 가릴 수 없다. 클라이언트 익명 인증(Privacy Pass 등)은 범위 밖이다.",
  ohttpEnd: "OHTTP 보호는 AI 쪽 OHTTP 게이트웨이가 캡슐을 여는 곳에서 끝난다. 그 뒤 노드 처리는 확인서·처리 증거 대조(경로 ③)로만 확인한다.",
  inside: "실습의 기관 내부 구간에는 N2SF 통제를 적용한다. mTLS는 발표 이후 적용 항목이다.",
  controlScope: "관제가 통제하는 것은 기관 쪽 송신 정책과 키·릴레이 선택뿐이다. 릴레이와 노드는 기관이 통제하지 않는다.",
  mapping: "통제 ID 는 원문 확인된 IF-2, IF-14, N2SF-ORG1-1, N2SF-ORG1-2 외에는 '부록 1 확인 필요'로 표시한다.",
  noRaw: "이 화면에는 원문과 사용자·단말 식별자 원값이 없다. 참조값은 기관 키 HMAC 이다.",
  localLimit:
    "로컬 모드(scripts/local_up.sh)는 단말·서비스·시험 발급자 열쇠가 한 호스트에 있다. 역할 통제는 호스트 사용자에 대한 보호가 아니며, 영역 분리는 Docker·VM 배치에서만 시험한다.",
  delivery:
    "PC02에서 core는 관제 이벤트 전에 정지 상태 파일에 쓴다. 파일 쓰기에 성공한 경우 관제 연결이 실패해도 정지는 유지된다. 정지 상태 저장 확인이 필요한 목적지 수와 전송 실패 건수를 표시한다.",
} as const;

/** 근거를 넘는 표현. 화면·문서에 쓰지 않는다. */
export const BANNED_PHRASES: readonly string[] = banned.phrases;
export const BANNED_PATTERNS: readonly RegExp[] = banned.patterns.map((p) => new RegExp(p, "u"));

/** 문장에서 찾은 금지 표현(문구 또는 정규식 원문). */
export function overclaims(text: string): string[] {
  const condition = new RegExp(banned.condition, "u");
  const sentences = text.split(/\r?\n|[.!?](?=\s|$)/u);
  const unqualified = sentences.filter((sentence) => !condition.test(sentence));
  return [
    ...BANNED_PHRASES.filter((w) => text.includes(w)),
    ...banned.patterns.filter((_, i) => BANNED_PATTERNS[i]!.test(text)),
    ...banned.conditional_patterns.filter((p) => unqualified.some((sentence) => new RegExp(p, "u").test(sentence))),
  ];
}
