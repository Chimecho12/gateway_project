// 관리 대시보드(IF-UI-02, FR-OPS-01). 관리망 전용. 판정 기록, 정책(승인 목록 읽기), 증적 내보내기(FR-LOG-07),
// 조작 기록(FR-LOG-08), 단말 상태 목록(FR-ICN-01·02, D4), 사후 감사(DeepProve, 감사자 역할, D7)가 동작하고,
// 사용자·역할은 메뉴와 '12/7 뒤' 안내만 둔다.
import { Shell, type NavItem } from "../../shared/components/Shell";
import { TokenGate } from "../../shared/components/TokenGate";
import { useRoute } from "../../shared/router";
import { AuditPage } from "./pages/AuditPage";
import { DpAuditPage } from "./pages/DpAuditPage";
import { EvidencePage } from "./pages/EvidencePage";
import { LaterPage } from "./pages/LaterPage";
import { PolicyPage } from "./pages/PolicyPage";
import { TerminalsPage } from "./pages/TerminalsPage";
import { VerdictDetail } from "./pages/VerdictDetail";
import { VerdictsPage } from "./pages/VerdictsPage";

export const NAV: NavItem[] = [
  { id: "verdicts", label: "판정 기록" },
  { id: "policy", label: "정책" },
  { id: "export", label: "증적 내보내기" },
  { id: "audit", label: "조작 기록" },
  { id: "terminals", label: "단말" },
  { id: "dp-audit", label: "사후 감사" },
  { id: "users", label: "사용자·역할", later: true },
];

export function App() {
  const route = useRoute();
  const page = route[0] ?? "verdicts";
  let body;
  if (page === "verdicts" && route[1]) body = <VerdictDetail requestRef={route[1]} />;
  else if (page === "verdicts") body = <VerdictsPage />;
  else if (page === "policy") body = <PolicyPage />;
  else if (page === "export") body = <EvidencePage />;
  else if (page === "audit") body = <AuditPage />;
  else if (page === "terminals") body = <TerminalsPage />;
  else if (page === "dp-audit") body = <DpAuditPage />;
  else if (page === "users") body = <LaterPage which={page} />;
  else body = <VerdictsPage />;
  return (
    <TokenGate app="관리 대시보드">
      <Shell title="관리 대시보드" sub="관리망 전용 · 기관 안 판정 기록·정책·증적·조작 기록·단말 상태·사후 감사" nav={NAV} current={page}>
        {body}
      </Shell>
    </TokenGate>
  );
}
