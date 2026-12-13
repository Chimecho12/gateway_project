// 화면 시험 공통 준비. jsdom 에 없는 브라우저 기능(React Flow 가 쓰는 ResizeObserver·DOMMatrixReadOnly)을 흉내 내고,
// 시험마다 토큰·주소·DOM 을 비운다.
import { cleanup } from "@testing-library/react";
import { afterEach, beforeEach } from "vitest";

class ResizeObserverStub {
  observe(): void {}
  unobserve(): void {}
  disconnect(): void {}
}

class DOMMatrixStub {
  m22: number;
  constructor(transform?: string) {
    const scale = transform?.match(/scale\(([0-9.]+)\)/)?.[1];
    this.m22 = scale ? Number(scale) : 1;
  }
}

const g = globalThis as unknown as Record<string, unknown>;
g.ResizeObserver ??= ResizeObserverStub;
g.DOMMatrixReadOnly ??= DOMMatrixStub;

beforeEach(() => {
  window.sessionStorage.clear();
  window.location.hash = "";
});

afterEach(() => {
  cleanup();
});
