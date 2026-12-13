// 읽기 상태 표시(불러오는 중·오류·갱신 시각)와 열쇠-값 목록.
import type { ReactNode } from "react";
import { describeError } from "../api";
import { ErrorBanner } from "./Banner";

export function Loadable<T>({ state, children }: { state: { data: T | null; error: unknown; loading: boolean }; children: (data: T) => ReactNode }) {
  if (state.error && !state.data) return <ErrorBanner message={describeError(state.error)} />;
  if (!state.data) return <p className="muted">{state.loading ? "불러오는 중…" : "자료 없음"}</p>;
  return (
    <>
      {state.error ? <ErrorBanner message={`최근 갱신 실패: ${describeError(state.error)}`} /> : null}
      {children(state.data)}
    </>
  );
}

export function Refresh({ onClick, updatedAt, loading }: { onClick: () => void; updatedAt: number | null; loading: boolean }) {
  return (
    <div className="row small muted">
      <span>{updatedAt ? `갱신 ${new Date(updatedAt).toLocaleTimeString("ko-KR", { hour12: false })}` : ""}</span>
      <button className="btn" type="button" onClick={onClick} disabled={loading}>
        {loading ? "읽는 중" : "새로 읽기"}
      </button>
    </div>
  );
}

export function KeyValues({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="kv">
      {items.map(([k, v]) => (
        <div key={k} style={{ display: "contents" }}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}
