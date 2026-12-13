// 화면은 원문 필드가 없는 응답만 그린다. 원문 칸이 있거나 JSON 이 아닌 응답은 그리지 않고 오류로 보인다.
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { App as AdminApp } from "../admin/src/App";
import { ApiError, apiGet, findRawFields } from "../shared/api";
import { FIXTURES, login, mockFetch } from "./helpers";

describe("원문 없는 응답만", () => {
  it("중첩된 원문 칸을 찾는다", () => {
    expect(findRawFields({ a: [{ b: { messages: [] } }], content: "x" })).toEqual(["$.a[0].b.messages", "$.content"]);
    expect(findRawFields(FIXTURES.verdicts)).toEqual([]);
    expect(findRawFields(FIXTURES.flow)).toEqual([]);
    expect(findRawFields(FIXTURES.trace)).toEqual([]);
    expect(findRawFields(FIXTURES.observations)).toEqual([]);
    expect(findRawFields(FIXTURES.experiments)).toEqual([]);
  });

  it("원문 칸이 있는 응답은 거부한다", async () => {
    login();
    mockFetch((path) => (path.startsWith("/v1/verdicts") ? { body: { count: 1, records: [{ request_ref: "a", prompt: "원문-표식-7731" }] } } : undefined));
    await expect(apiGet("/v1/verdicts")).rejects.toMatchObject({ kind: "raw_fields" });
    render(<AdminApp />);
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("원문"));
    expect(document.body.textContent).not.toContain("원문-표식-7731");
  });

  it("JSON 이 아닌 응답(HTML)은 해석하지 않는다", async () => {
    login();
    mockFetch(() => ({ body: "<img src=x onerror=alert(1)>표식-HTML", contentType: "text/html" }));
    const err = await apiGet("/v1/policy").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).kind).toBe("not_json");
    render(<AdminApp />);
    await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());
    expect(document.querySelector("img")).toBeNull();
    expect(document.body.textContent).not.toContain("표식-HTML");
  });

  it("정상 판정 기록은 표로 그리고 원문 없이 코드·통제 ID·버전을 보인다", async () => {
    login();
    mockFetch();
    render(<AdminApp />);
    expect((await screen.findAllByRole("button", { name: /^요청 .* 선택$/ })).length).toBe(FIXTURES.verdicts.records.length);
    fireEvent.click(screen.getByRole("button", { name: "세부 항목 보기" }));
    const rows = await screen.findAllByRole("button", { name: /상세 보기/ });
    expect(screen.getByRole("columnheader", { name: "통제 ID" })).toBeTruthy();
    expect(screen.getByRole("columnheader", { name: "판정 코드" })).toBeTruthy();
    expect(rows.length).toBe(FIXTURES.verdicts.records.length);
    expect(document.body.textContent).toContain(FIXTURES.verdicts.records[0]?.policy_version ?? "없음");
  });

  it("허용하지 않는 경로는 부르지 않는다", async () => {
    await expect(apiGet("/v1/../admin")).rejects.toMatchObject({ kind: "bad_path" });
    await expect(apiGet("https://evil.test/v1/x")).rejects.toMatchObject({ kind: "bad_path" });
  });
});
