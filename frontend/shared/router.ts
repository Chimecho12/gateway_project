// 해시 주소(#/화면/인자) 만으로 화면을 바꾼다. 정적 파일 서버에 대체 경로를 둘 필요가 없다.
import { useSyncExternalStore } from "react";

function subscribe(listener: () => void): () => void {
  window.addEventListener("hashchange", listener);
  return () => window.removeEventListener("hashchange", listener);
}

function current(): string {
  return window.location.hash;
}

export function parseHash(hash: string): string[] {
  const body = hash.replace(/^#\/?/, "");
  if (!body) return [];
  return body
    .split("/")
    .filter(Boolean)
    .map((p) => {
      try {
        return decodeURIComponent(p);
      } catch {
        return "";
      }
    });
}

export function useRoute(): string[] {
  return parseHash(useSyncExternalStore(subscribe, current, () => ""));
}

export function href(...parts: string[]): string {
  return `#/${parts.map((p) => encodeURIComponent(p)).join("/")}`;
}

export function navigate(...parts: string[]): void {
  window.location.hash = href(...parts);
}
