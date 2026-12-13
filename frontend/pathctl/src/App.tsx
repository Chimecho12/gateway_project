// 경로 관제 대시보드(IF-UI-03, IF-UI-04). 흐름도 → 실시간(시연) → 요청 추적 → OHTTP 상태 → 위험·통제 → 비식별 조건 → 시험 관측.
// control(관리망)에서 열면 관리자 토큰으로 pathmon 읽기 중계·승인·시험 관측까지 쓰고,
// pathmon(경계 VM 내부)에서 열면 토큰 없이 관제 읽기만 쓴다(승인·시험 관측은 control 에서만).
import { Shell, type NavItem } from "../../shared/components/Shell";
import { TokenGate } from "../../shared/components/TokenGate";
import { useRoute } from "../../shared/router";
import { ConditionsPage } from "./pages/ConditionsPage";
import { FlowPage } from "./pages/FlowPage";
import { LivePage } from "./pages/LivePage";
import { ObservationPage } from "./pages/ObservationPage";
import { OhttpPage } from "./pages/OhttpPage";
import { RiskPage } from "./pages/RiskPage";
import { TraceDetail, TraceList } from "./pages/TracePage";

export const NAV: NavItem[] = [
  { id: "flow", label: "흐름도" },
  { id: "live", label: "실시간" },
  { id: "trace", label: "요청 추적" },
  { id: "ohttp", label: "OHTTP 상태" },
  { id: "risk", label: "위험·통제" },
  { id: "conditions", label: "비식별 조건" },
  { id: "observe", label: "시험 관측" },
];

export function App() {
  const route = useRoute();
  const page = route[0] ?? "flow";
  let body;
  if (page === "trace" && route[1]) body = <TraceDetail requestRef={route[1]} />;
  else if (page === "trace") body = <TraceList />;
  else if (page === "live") body = <LivePage />;
  else if (page === "ohttp") body = <OhttpPage />;
  else if (page === "risk") body = <RiskPage />;
  else if (page === "conditions") body = <ConditionsPage />;
  else if (page === "observe") body = <ObservationPage />;
  else body = <FlowPage />;
  return (
    <TokenGate app="경로 관제" allowAnonymous>
      <Shell title="경로 관제" sub="기관 밖 구간의 경로·보호 방식·판정 관제" nav={NAV} current={page === "trace" ? "trace" : NAV.some((n) => n.id === page) ? page : "flow"}>
        {body}
      </Shell>
    </TokenGate>
  );
}
