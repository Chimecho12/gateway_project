// 두 화면 공통 틀: 왼쪽 메뉴, 토큰 상태, 본문. 메뉴 숨김은 편의일 뿐이며 권한 판단은 control 이 한다.
import { useState, type ReactNode } from "react";
import { clearToken, tokenInfo, useToken } from "../auth";
import { fmtTime } from "../format";
import { href } from "../router";

const icons: Record<string, string> = {
  "flow": "M4 16v-2a3 3 0 0 1 3-3h10a3 3 0 0 0 3-3V6M3 5h5v4H3zM16 15h5v4h-5zM8 7h3m2 10h3M4 15a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM20 2a2 2 0 1 0 0 4 2 2 0 0 0 0-4z",
  "live": "M2 12h5l3-8 4 16 3-8h5",
  "trace": "M5 3h9l5 5v13H5zM14 3v5h5M9 12h6m-6 4h6",
  "ohttp": "M16 3a5 5 0 1 1-2 10l-4 4H7v3H3v-4l8-8a5 5 0 0 1 5-5zM17 7v.5",
  "risk": "M12 2 4 5v7c0 5 4 8 8 10 4-2 8-5 8-10V5zM12 7v5m0 4v.1",
  "conditions": "M3 3l18 18M10 5q8-1 12 7l-3 4M5 7l-3 5q6 10 15 5m-7-7a3 3 0 0 0 4 4",
  "observe": "M4 20v-6M11 20V4M18 20V9",
  "verdicts": "M3 6l2 2 4-4m3 2h9M3 13l2 2 4-4m3 2h9M3 20h18",
  "policy": "M12 2 4 5v7c0 5 4 8 8 10 4-2 8-5 8-10V5z",
  "export": "M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5",
  "audit": "M3 6v5h5M3 11a9 9 0 1 1 2 7M12 7v5l4 2",
  "terminals": "M5 4h14a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM12 18v3m-4 0h8",
  "dp-audit": "M3 3v18h18M7 15l5-5 3 3 6-8",
  "users": "M2 21v-2a5 5 0 0 1 5-5h3a5 5 0 0 1 5 5v2M8 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8M16 4a4 4 0 0 1 0 7m2 4a5 5 0 0 1 4 5",
  "fold": "M3 3h18v18H3zM9 3v18m7-12-3 3 3 3"
};

function Icon({ name }: { name: string }) {
  return (
    <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
      <path d={icons[name]} />
    </svg>
  );
}

export interface NavItem {
  id: string;
  label: string;
  later?: boolean;
}

export function Shell({ title, nav, current, children }: { title: string; nav: NavItem[]; current: string; children: ReactNode }) {
  const [folded, setFolded] = useState(false);
  const token = useToken();
  const info = tokenInfo(token);
  return (
    <div className={folded ? "shell folded" : "shell"}>
      <header className="shell-header">
        <div className="shell-brand">
          <svg width="21" height="24" viewBox="0 0 20 24" aria-hidden="true">
            <path fill="currentColor" fillRule="evenodd" d="M10 1 1 5v6c0 6 4 10 9 12 5-2 9-6 9-12V5zm0 4v14c3-2 5-4 5-8V7z" />
          </svg>
          CUSTODY <span>N2SF</span>
        </div>
        <h1>{title}</h1>
        <div className="shell-auth">
          {token ? (
            <>
              <span>{info?.roles.length ? info.roles.join(", ") : "역할 정보 없음"}</span>
              {info?.exp ? <span>만료 {fmtTime(info.exp)}</span> : null}
              <button className="btn" type="button" onClick={clearToken}>토큰 바꾸기</button>
            </>
          ) : (
            <span>인증 없이 조회 중 · 읽기 전용</span>
          )}
        </div>
      </header>
      <nav className="shell-nav" aria-label="화면 메뉴">
        <ul id="shell-links">
          {nav.map((n) => (
            <li key={n.id}>
              <a href={href(n.id)} title={n.label} aria-label={n.label} aria-current={current === n.id ? "page" : undefined}>
                <Icon name={n.id} /><span>{n.label}</span>
                {n.later ? <span className="later">준비 중</span> : null}
              </a>
            </li>
          ))}
        </ul>
        <button className="shell-fold" type="button" onClick={() => setFolded(!folded)} aria-expanded={!folded}
          aria-controls="shell-links" aria-label={folded ? "메뉴 펼치기" : "메뉴 접기"} title={folded ? "메뉴 펼치기" : "메뉴 접기"}>
          <Icon name="fold" /><span>메뉴 접기</span>
        </button>
      </nav>
      <main className="shell-main">{children}</main>
    </div>
  );
}

export function PageHead({ title, lead, right }: { title: string; lead?: ReactNode; right?: ReactNode }) {
  return (
    <header className="row page-head" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
      <div>
        <h2 className="page-title">{title}</h2>
        {lead ? <p className="page-lead">{lead}</p> : null}
      </div>
      {right}
    </header>
  );
}
