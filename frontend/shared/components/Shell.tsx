// 두 화면 공통 틀: 왼쪽 메뉴, 토큰 상태, 본문. 메뉴 숨김은 편의일 뿐이며 권한 판단은 control 이 한다.
import type { ReactNode } from "react";
import { clearToken, tokenInfo, useToken } from "../auth";
import { fmtTime } from "../format";
import { href } from "../router";

export interface NavItem {
  id: string;
  label: string;
  later?: boolean;
}

export function Shell({ title, sub, nav, current, children }: { title: string; sub: string; nav: NavItem[]; current: string; children: ReactNode }) {
  const token = useToken();
  const info = tokenInfo(token);
  return (
    <div className="shell">
      <nav className="shell-nav" aria-label="화면 메뉴">
        <h1>{title}</h1>
        <p className="sub">{sub}</p>
        <ul>
          {nav.map((n) => (
            <li key={n.id}>
              <a href={href(n.id)} aria-current={current === n.id ? "page" : undefined}>
                <span>{n.label}</span>
                {n.later ? <span className="later">12/7 뒤</span> : null}
              </a>
            </li>
          ))}
        </ul>
        <div className="foot">
          {token ? (
            <>
              <div>역할: {info?.roles.length ? info.roles.join(", ") : "알 수 없음"}</div>
              <div>만료: {info?.exp ? fmtTime(info.exp) : "-"}</div>
              <button className="btn" type="button" onClick={clearToken}>
                토큰 바꾸기
              </button>
            </>
          ) : (
            <div>토큰 없이 보는 중(읽기 전용)</div>
          )}
        </div>
      </nav>
      <main className="shell-main">{children}</main>
    </div>
  );
}

export function PageHead({ title, lead, right }: { title: string; lead?: ReactNode; right?: ReactNode }) {
  return (
    <header className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
      <div>
        <h2 className="page-title">{title}</h2>
        {lead ? <p className="page-lead">{lead}</p> : null}
      </div>
      {right}
    </header>
  );
}
