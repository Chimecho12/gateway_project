// 시험 관측 탭: 배너가 항상 붙고, 릴레이·노드가 본 것을 나란히, 2×2 결과판과 바이트 비교를 그린다(FR-PTH-10, IF-UI-04, NFR-USE-05).
import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { App } from "../pathctl/src/App";
import { relayBytesByPath } from "../pathctl/src/pages/ObservationPage";
import type { ObservationRecord } from "../shared/types/api";
import { FIXTURES, login, mockFetch } from "./helpers";

describe("시험 관측 탭", () => {
  it("토큰이 있으면 배너와 함께 관측·실험 결과를 그린다", async () => {
    login();
    mockFetch();
    window.location.hash = "#/observe";
    render(<App />);
    const banner = screen.getByRole("note", { name: "시험 관측 배너" });
    expect(banner.textContent).toContain("실제 운영에서는 볼 수 없음");
    const side = await screen.findByTestId("side-by-side");
    expect(within(side).getByText("릴레이가 본 것")).toBeTruthy();
    expect(within(side).getByText("노드가 본 것")).toBeTruthy();
    const board = await screen.findByTestId("board-2x2");
    expect(board.querySelector("[data-cell=H]")?.textContent).toContain("a = 1.00");
    expect(board.querySelector("[data-cell=O1]")?.textContent).toContain("a = 1.00");
    expect(board.querySelector("[data-cell=O1]")?.textContent).toContain("기준 충족");
    expect(board.querySelector("[data-cell=O2]")?.textContent).toContain("기준 충족");
    expect(board.querySelector("[data-cell=O2]")?.textContent).toContain("기관 식별 필드 0종");
    expect(board.querySelector("[data-cell=O0]")?.textContent).toContain("기준 충족");
    expect(document.querySelector("[data-previous=ohttp]")?.textContent).toContain("기준 미충족");
    expect(screen.getByTestId("bytes-compare").textContent).toContain("OHTTP");
  });

  it("토큰 없이 연 경우에도 배너는 붙고 자료는 control 에서만 본다고 알린다", () => {
    mockFetch();
    window.location.hash = "#/observe";
    render(<App />);
    screen.getByRole("button", { name: /토큰 없이 보기/ }).click();
    return screen.findByRole("note", { name: "시험 관측 배너" }).then((banner) => {
      expect(banner.textContent).toContain("실제 운영에서는 볼 수 없음");
      expect(screen.getByText(/관리망에서 관리자 토큰으로 인증하세요/)).toBeTruthy();
    });
  });

  it("릴레이 바이트를 경로별로 묶는다", () => {
    const rows = relayBytesByPath(FIXTURES.observations.records as unknown as ObservationRecord[]);
    expect(rows.every((r) => r.count > 0 && r.min <= r.mean && r.mean <= r.max)).toBe(true);
    expect(rows.find((r) => r.path === "ohttp")?.plaintext).toBe(0);
  });
});
