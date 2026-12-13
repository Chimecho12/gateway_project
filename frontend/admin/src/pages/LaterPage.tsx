// 발표 뒤(12/7 뒤)에 완성할 관리 화면의 틀(FR-OPS-01). 메뉴와 안내만 둔다.
import { LaterBanner } from "../../../shared/components/Banner";
import { PageHead } from "../../../shared/components/Shell";

const PAGES = {
  users: {
    title: "사용자·역할",
    items: ["Keycloak 사용자·역할 읽기", "역할별 허용 템플릿·목적지", "역할 매핑 수정(정책 묶음 서명)"],
    ids: "FR-OPS-01, FR-LAB-01",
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
