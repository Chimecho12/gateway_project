// 요청 추적: 첫 화면(흐름도)에서 판정 근거(코드·통제 ID)까지 세 번 이내의 선택으로 닿는다(NFR-USE-04, FR-PTH-03).
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { App } from "../pathctl/src/App";
import { firstStage, traceRows } from "../pathctl/src/pages/TracePage";
import type { TraceView } from "../shared/types/api";
import { FIXTURES, login, mockFetch } from "./helpers";

const REF = FIXTURES.trace.request_ref;

function clicker() {
  let n = 0;
  return {
    click(el: Element) {
      n += 1;
      fireEvent.click(el);
    },
    get count() {
      return n;
    },
  };
}

describe("요청 추적 세 번 이내", () => {
  it("흐름도의 최근 요청을 한 번 누르면 판정 근거가 열려 있다", async () => {
    login();
    mockFetch();
    const c = clicker();
    render(<App />);
    const row = await screen.findByRole("button", { name: `요청 ${REF.slice(0, 12)}… 추적` });
    c.click(row);
    const evidence = await screen.findByTestId("trace-evidence");
    await waitFor(() => expect(within(evidence).getAllByText("D-DRF").length).toBeGreaterThan(0));
    expect(within(evidence).getAllByText("반입 판정", { exact: false }).length).toBeGreaterThan(0);
    expect(within(evidence).getAllByText(/부록 1 확인 필요|IF-/).length).toBeGreaterThan(0);
    expect(c.count).toBeLessThanOrEqual(3);
  });

  it("메뉴 → 요청 → 단계 세 번으로 어떤 단계의 근거든 연다", async () => {
    login();
    mockFetch();
    const c = clicker();
    render(<App />);
    c.click(await screen.findByRole("link", { name: "요청 추적" }));
    await waitFor(() => expect(window.location.hash).toBe("#/trace")); // jsdom 은 앵커 이동을 다음 작업에서 한다
    await screen.findByRole("heading", { name: "요청 추적" });
    c.click(await screen.findByRole("button", { name: `요청 ${REF.slice(0, 12)}… 추적` }));
    const dlp = await screen.findByRole("button", { name: /^DLP/ });
    c.click(dlp);
    expect(dlp.getAttribute("aria-pressed")).toBe("true");
    const evidence = screen.getByTestId("trace-evidence");
    expect(within(evidence).getByText("판정 근거: DLP")).toBeTruthy();
    await screen.findByTestId("evidence-dlp");
    expect(screen.getByTestId("defaults-used").textContent?.length ?? 0).toBeGreaterThan(0);
    expect(c.count).toBe(3);
  });

  it("텔레메트리 단계를 화면 단계로 묶고 송신에 key_id·릴레이를 붙인다", () => {
    const rows = traceRows((FIXTURES.trace as unknown as TraceView).steps);
    expect(rows.map((r) => r.key)).toEqual(["auth", "posture", "format", "dlp", "certificate", "send", "import", "deliver"]);
    const send = rows.find((r) => r.key === "send");
    expect(send?.extra?.some((x) => x.startsWith("key_id"))).toBe(true);
    expect(rows.find((r) => r.key === "deliver")?.result).toBe("not_reached");
    expect(firstStage(rows)).toBe("import");
  });
});
