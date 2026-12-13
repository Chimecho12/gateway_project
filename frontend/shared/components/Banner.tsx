// 실험 정책·시험 관측 배너(NFR-USE-05, IF-UI-04). 운영 자료와 실험 자료가 섞여 보이지 않게 한다.
import type { ReactNode } from "react";

export const OBSERVATION_BANNER = "실제 운영에서는 볼 수 없음";

/** 시험 관측 탭에 고정으로 붙는 배너. 서버가 보낸 banner 문구가 다르면 서버 문구를 함께 보인다. */
export function ObservationBanner({ serverText }: { serverText?: string | null }) {
  return (
    <div className="banner banner-obs" role="note" aria-label="시험 관측 배너" data-banner="observation">
      <strong>시험 관측: {OBSERVATION_BANNER}</strong>
      <span>
        릴레이·노드가 본 것은 실험자가 호스트에서 SSH 로 읽어 관리망 control 에 올린 시험 자료다. 기관 관제 자료가 아니며, 경계 VM 과 외부 VM 사이에 새 경로를
        만들지 않았다(IF-NET-07).
        {serverText && serverText !== OBSERVATION_BANNER ? ` 서버 표시: ${serverText}` : null}
      </span>
    </div>
  );
}

export interface ExperimentState {
  transport_mode?: string | null;
  experiments?: { ohttp_only?: boolean; current_certificate?: boolean; api_key_in_capsule?: boolean } | null;
  experimental?: boolean;
  path_mode?: string | null;
}

/** 실험 정책이 켜져 있으면 그 이유를 돌려준다. 하나도 없으면 빈 배열이다. */
export function experimentReasons(s: ExperimentState): string[] {
  const out: string[] = [];
  if (s.experiments?.ohttp_only) out.push("경로 ②(OHTTP 단독) 실험 판: 확인서·처리 증거 대조를 끈다");
  if (s.experiments?.current_certificate)
    out.push("현행 확인서(O1) 실험 판: 실험자 요청은 경로 ③ 노드에 기관 키 서명·세션 연쇄가 든 현행 확인서를 보낸다(기본은 외부용 확인서)");
  if (s.experiments?.api_key_in_capsule)
    out.push("캡슐 안 API 키 실험 판(PC04): egress 가 캡슐 안에 기관 API 키 헤더를 넣으려 하고 식별 위생 검사가 B-IDN 으로 판정해 보내지 않는다");
  if (s.transport_mode === "plain_allowed") out.push("평문 허용(경로 ① 비교 실험용, transport.mode = plain_allowed)");
  if (s.experimental) out.push("이 요청은 실험 정책으로 나간 요청이다(experimental = true, 사유는 단계 메모)");
  if (s.path_mode === "plain") out.push("이 요청은 경로 ① 평문 중계로 나갔다(중계자가 내용을 읽을 수 있음)");
  return out;
}

export function ExperimentBanner({ reasons, children }: { reasons: readonly string[]; children?: ReactNode }) {
  if (reasons.length === 0) return null;
  return (
    <div className="banner banner-exp" role="note" aria-label="실험 정책 배너" data-banner="experiment">
      <strong>실험 정책</strong>
      <span>
        {reasons.join(" / ")}. 비교 실험용 설정이며 운영 정책이 아니다.
        {children}
      </span>
    </div>
  );
}

/** 발표 뒤(12/7 뒤) 완성할 화면의 자리. */
export function LaterBanner({ what }: { what: string }) {
  return (
    <div className="banner banner-later" role="note" data-banner="later">
      <strong>12/7 뒤</strong>
      <span>{what}</span>
    </div>
  );
}

export function ErrorBanner({ message }: { message: string }) {
  return (
    <div className="banner banner-error" role="alert">
      <strong>오류</strong>
      <span>{message}</span>
    </div>
  );
}
