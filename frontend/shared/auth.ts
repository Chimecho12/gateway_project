// 관리자 토큰 보관(탭 단위 sessionStorage). 토큰의 진위·역할 판단은 언제나 control 이 다시 한다(분석서 4.1).
// 화면은 표시용으로 역할과 만료 시각만 읽고, 사용자 sub 같은 식별자 원값은 읽지도 보이지도 않는다.
// localStorage 에는 두지 않는다(R1-L4): localStorage 는 탭·창을 닫아도 남고 같은 출처의 모든 탭이 공유해, 수명이 짧은
// 관리자 토큰(Keycloak 300초)이 디스크에 오래 남는다. sessionStorage 는 그 탭에만 있고 탭을 닫으면 지워지며,
// 새로 고침 뒤에도 남아 관리자가 화면을 다시 띄울 때마다 토큰을 붙여 넣지 않아도 된다. 어느 저장소든 같은 출처의
// 스크립트는 읽을 수 있으므로 XSS 방어는 CSP(script-src·style-src 'self', 'unsafe-inline' 없음)와 서버 응답을 HTML 로
// 해석하지 않는 화면 구현이 맡는다. sessionStorage 를 쓸 수 없는 환경이면 메모리에만 둔다.
import { useSyncExternalStore } from "react";

const KEY = "n2sf.ui.token";
const listeners = new Set<() => void>();
let memory: string | null = null;

function storage(): Storage | null {
  try {
    return typeof window !== "undefined" ? window.sessionStorage : null;
  } catch {
    return null;
  }
}

export function getToken(): string | null {
  const s = storage();
  return s ? s.getItem(KEY) : memory;
}

function emit(): void {
  for (const l of listeners) l();
}

export function setToken(token: string): void {
  const s = storage();
  if (s) s.setItem(KEY, token);
  else memory = token;
  emit();
}

export function clearToken(): void {
  const s = storage();
  if (s) s.removeItem(KEY);
  memory = null;
  emit();
}

export function subscribeToken(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useToken(): string | null {
  return useSyncExternalStore(subscribeToken, getToken, () => null);
}

const JWT = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/;

export function looksLikeJwt(token: string): boolean {
  return token.length < 8192 && JWT.test(token);
}

export interface TokenInfo {
  roles: string[];
  exp: number | null;
}

function b64urlDecode(part: string): string {
  const pad = part.length % 4 === 0 ? "" : "=".repeat(4 - (part.length % 4));
  const bin = atob(part.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

/** 표시용으로만 역할과 만료를 읽는다. 서명은 확인하지 않는다(확인은 control 몫). */
export function tokenInfo(token: string | null): TokenInfo | null {
  if (!token || !looksLikeJwt(token)) return null;
  try {
    const payload: unknown = JSON.parse(b64urlDecode(token.split(".")[1] ?? ""));
    if (typeof payload !== "object" || payload === null) return null;
    const p = payload as { exp?: unknown; realm_access?: { roles?: unknown } };
    const roles = Array.isArray(p.realm_access?.roles) ? p.realm_access.roles.filter((r): r is string => typeof r === "string") : [];
    return { roles, exp: typeof p.exp === "number" ? p.exp : null };
  } catch {
    return null;
  }
}
