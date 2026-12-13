// 발표 뒤(12/7 뒤)에 완성할 관리 화면의 틀(FR-OPS-01). 메뉴와 안내만 둔다.
import { LaterBanner } from "../../../shared/components/Banner";
import { PageHead } from "../../../shared/components/Shell";

const PAGES = {
  terminals: {
    title: "단말",
    items: ["단말 목록, heartbeat, osquery 상태, 적용 정책 판", "격리·해제·인증서 폐기(에이전트가 가져가는 방식)", "단말 기인 판정이 반복된 단말 격리(E01)"],
    ids: "FR-OPS-01, FR-ICN-01, E01~E03",
  },
  users: {
    title: "사용자·역할",
    items: ["Keycloak 사용자·역할 읽기", "역할별 허용 템플릿·목적지", "역할 매핑 수정(정책 묶음 서명)"],
    ids: "FR-OPS-01, FR-LAB-01",
  },
  export: {
    title: "증적 내보내기",
    items: ["통제 ID 별 판정 건수·최근 사례·기록 위치(매핑표 이행 증적 열)", "CSV·JSON 내보내기", "부록 1 대조가 끝난 통제부터 채움(NFR-POL-07)"],
    ids: "FR-OPS-01, UC-04",
  },
} as const;

export function LaterPage({ which }: { which: keyof typeof PAGES }) {
  const p = PAGES[which];
  return (
    <>
      <PageHead title={p.title} lead={`관련 요구사항: ${p.ids}`} />
      <LaterBanner what={`${p.title} 화면은 발표 뒤에 완성한다. 지금은 메뉴와 안내만 있다.`} />
      <div className="card">
        <h2>완성 때 들어갈 것</h2>
        <ul>
          {p.items.map((i) => (
            <li key={i}>{i}</li>
          ))}
        </ul>
      </div>
    </>
  );
}
