// 실험 정책·시험 관측 배너(NFR-USE-05, IF-UI-04). 운영 자료와 실험 자료가 섞여 보이지 않게 한다.
import type { ReactNode } from "react";

export const OBSERVATION_BANNER = "실제 운영에서는 볼 수 없음";

/** 시험 관측 탭에 고정으로 붙는 배너. 서버가 보낸 banner 문구가 다르면 서버 문구를 함께 보인다. */
export function ObservationBanner({ serverText }: { serverText?: string | null }) {
  return (
    <div className="banner banner-obs" role="note" aria-label="시험 관측 배너" data-banner="observation">
      <strong>시험 관측: {OBSERVATION_BANNER}</strong>
      <span>
        실험자가 호스트에서 SSH로 수집해 관리망에 올린 릴레이와 노드의 시험 자료입니다. 실제 운영 관제에서는 볼 수 없습니다. 수집을 위해 VM 간 연결을 추가하지 않았습니다.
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
  if (s.experiments?.ohttp_only) out.push("경로 ②는 OHTTP만 사용하며 확인서와 처리 증거를 대조하지 않습니다.");
  if (s.experiments?.current_certificate)
    out.push("경로 ③에서 실험자 요청에는 기관 서명과 세션 기록이 담긴 현행 확인서(O1)를 사용합니다.");
  if (s.experiments?.api_key_in_capsule)
    out.push("기관 API 키가 캡슐에 포함되면 전송을 차단합니다(B-IDN).");
  if (s.transport_mode === "plain_allowed") out.push("비교 실험을 위해 경로 ①에서 평문 전송을 허용했습니다.");
  if (s.experimental) out.push("실험 정책을 적용한 요청입니다. 처리 단계에서 사유를 확인하세요.");
  if (s.path_mode === "plain") out.push("이 요청은 경로 ①로 평문 전송되어 중계자가 내용을 읽을 수 있습니다.");
  return out;
}

export function ExperimentBanner({ reasons, children }: { reasons: readonly string[]; children?: ReactNode }) {
  if (reasons.length === 0) return null;
  return (
    <div className="banner banner-exp" role="note" aria-label="실험 정책 배너" data-banner="experiment">
      <strong>실험 정책</strong>
      <span>
        {reasons.join(" ")} 비교 실험에만 사용하는 설정입니다.
        {children}
      </span>
    </div>
  );
}

/** 발표 뒤(12/7 뒤) 완성할 화면의 자리. */
export function LaterBanner({ what }: { what: string }) {
  return (
    <div className="banner banner-later" role="note" data-banner="later">
      <strong>준비 중</strong>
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
