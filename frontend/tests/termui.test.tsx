// 업무 단말 화면: 모델 응답을 HTML 로 해석하지 않고, 판정 위치·코드 설명을 보이며, 토큰이 없거나 만료면 안내하고,
// 예시 버튼은 입력창만 채운다(보내지 않는다).
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { App, TOKEN_MESSAGE, progressSteps } from "../termui/src/App";
import type { Answer, TermInfo } from "../termui/src/api";
import { EXAMPLES } from "../termui/src/examples";

const INFO: TermInfo = {
  terminal: "TERM…",
  token: { state: "ok", expires_at: 4102444800 },
  experimenter: false,
  destinations: [
    { model: "ext-ai", label: "외부 AI(ext-ai)" },
    { model: "int-ai", label: "기관 내부 AI(int-ai)" },
  ],
  documents: [
    { doc_id: "D-1001", title: "보도자료: 하반기 시민 안전 교육", grade: "O" },
    { doc_id: "D-3001", title: "대외비 시험 문서(합성)", grade: "C" },
  ],
  declares: ["O", "S", "C", "none"],
  transports: [{ id: "ohttp", label: "OHTTP(기본)" }],
  model_display: true,
  limits: { text_chars: 2000, docs: 3 },
};

const HOSTILE = '<img src=x onerror="alert(1)"><script>alert(2)</script><b>굵게</b> 끝';
const ALL = ["auth", "posture", "format", "dlp", "certificate", "send", "import", "deliver"];

const PASS: Answer = {
  action: "PASS",
  action_ko: "허용",
  codes: [],
  explain: [],
  notices: [],
  grade: "O",
  stages: ALL.map((stage) => ({ stage, result: stage === "posture" ? "unknown" : "pass", codes: [] })),
  stopped_at: null,
  answer: HOSTILE,
  model_id: "lab-ext-1",
  elapsed_ms: 812.4,
  gateway_ms: 640.1,
  request_ref: "0123456789ab…",
  transport: "ohttp",
  ohttp: true,
  experimental: false,
  evidence_check: "ok",
};

const BLOCK: Answer = {
  ...PASS,
  action: "BLOCK",
  action_ko: "차단",
  codes: ["I-EVD", "B-GRD"],
  explain: [{ code: "B-GRD", stage: "dlp", action: "BLOCK", meaning: "등급이 목적지 상한을 넘음", control_id: "부록 1 확인 필요" }],
  stages: ALL.map((stage) => ({
    stage,
    result: stage === "dlp" ? "block" : ["auth", "format"].includes(stage) ? "pass" : stage === "posture" ? "unknown" : "not_reached",
    codes: stage === "dlp" ? ["I-EVD", "B-GRD"] : [],
  })),
  stopped_at: "dlp",
  answer: null,
  model_id: null,
};

interface Posted {
  body: Record<string, unknown>;
}

function mockTerm(info: TermInfo, onAsk: (body: Record<string, unknown>) => { status?: number; body: unknown }): Posted[] {
  const posted: Posted[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(String(input), "http://term.test").pathname;
      let status = 200;
      let body: unknown;
      if (path === "/api/info") body = info;
      else if (path === "/api/ask" && init?.method === "POST") {
        const sent = JSON.parse(String(init.body)) as Record<string, unknown>;
        posted.push({ body: sent });
        const r = onAsk(sent);
        status = r.status ?? 200;
        body = r.body;
      } else {
        status = 404;
        body = { error: { code: "not_found", message: "없음" } };
      }
      return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    }),
  );
  return posted;
}

async function typeAndSend(text: string) {
  const box = (await screen.findByLabelText("질문")) as HTMLTextAreaElement;
  fireEvent.change(box, { target: { value: text } });
  const send = screen.getByRole("button", { name: "보내기" });
  await waitFor(() => expect((send as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(send);
}

describe("업무 단말 화면", () => {
  it("모델 응답은 HTML 로 해석하지 않고 글자 그대로 보인다", async () => {
    const posted = mockTerm(INFO, () => ({ body: PASS }));
    const { container } = render(<App />);
    await typeAndSend("Summarize the training program.");
    const answer = await screen.findByTestId("answer");
    expect(answer.textContent).toBe(HOSTILE);
    expect(answer.children).toHaveLength(0);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("b")).toBeNull();
    const result = screen.getByTestId("result");
    expect(result.getAttribute("data-action")).toBe("PASS");
    expect(within(result).getByText(/812ms/)).toBeTruthy();
    expect(within(result).getByText(/lab-ext-1/)).toBeTruthy();
    expect(posted[0]?.body).toEqual({ text: "Summarize the training program.", docs: [], declare: "O", model: "ext-ai", transport: "ohttp" });
    // 지난 질의 목록(이 탭에서만)
    expect(screen.getByRole("region", { name: "지난 질의(이 탭에서만)" }).textContent).toContain("Summarize the training program.");
  });

  it("응답한 모델 이름을 사람이 읽는 이름과 식별자로 보인다(GPT-2·Gemma 3)", async () => {
    for (const [id, label] of [
      ["gemma-3-270m-it", "Gemma 3 270M-it"],
      ["gpt2", "GPT-2 124M"],
    ]) {
      mockTerm(INFO, () => ({ body: { ...PASS, model_id: id, answer: "Paris." } }));
      const { unmount } = render(<App />);
      await typeAndSend("What is the capital of France?");
      const head = await screen.findByTestId("answer-model");
      expect(head.textContent).toContain(label);
      expect(head.textContent).toContain(`(${id})`);
      expect(screen.getByTestId("answer").textContent).toBe("Paris.");
      unmount();
    }
  });

  it("BLOCK 이면 판정 위치와 코드 설명을 보이고 모델 응답은 없다", async () => {
    mockTerm(INFO, () => ({ body: BLOCK }));
    render(<App />);
    await typeAndSend("민원인 850615-2345678 건 회신 문안을 작성해 주세요.");
    const result = await screen.findByTestId("result");
    expect(result.getAttribute("data-action")).toBe("BLOCK");
    expect(within(result).getByText("등급이 목적지 상한을 넘음")).toBeTruthy();
    expect(screen.queryByTestId("answer")).toBeNull();
    const progress = screen.getByTestId("progress");
    expect(progress.querySelector('[data-step="gw"]')?.getAttribute("data-result")).toBe("block");
    expect(progress.querySelector('[data-step="cert"]')?.getAttribute("data-result")).toBe("not_reached");
    expect(progress.textContent).toContain("판정 위치: 게이트웨이 검사에서 차단");
  });

  it("토큰이 없으면 안내를 보이고 보내기를 막는다", async () => {
    mockTerm({ ...INFO, token: { state: "missing", expires_at: null } }, () => ({ body: PASS }));
    render(<App />);
    const banner = await screen.findByTestId("token-banner");
    expect(banner.textContent).toContain(TOKEN_MESSAGE);
    fireEvent.change(screen.getByLabelText("질문"), { target: { value: "질문" } });
    expect((screen.getByRole("button", { name: "보내기" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("보내는 사이 토큰이 만료되면(401) 같은 안내를 보인다", async () => {
    mockTerm(INFO, () => ({ status: 401, body: { error: { code: "token_expired", message: TOKEN_MESSAGE } } }));
    render(<App />);
    await typeAndSend("질문");
    expect(await screen.findByText(TOKEN_MESSAGE, { selector: ".banner span" })).toBeTruthy();
  });

  it("예시 버튼은 입력창(과 자료·등급 선언)만 채우고 보내지 않는다", async () => {
    const posted = mockTerm(INFO, () => ({ body: PASS }));
    render(<App />);
    await screen.findByText("대외비 시험 문서(합성)");
    const rrn = EXAMPLES.find((e) => e.id === "rrn")!;
    fireEvent.click(screen.getByRole("button", { name: new RegExp(rrn.label) }));
    expect((screen.getByLabelText("질문") as HTMLTextAreaElement).value).toBe(rrn.text);
    const cdoc = EXAMPLES.find((e) => e.id === "c-doc")!;
    fireEvent.click(screen.getByRole("button", { name: new RegExp(cdoc.label) }));
    expect((screen.getByLabelText("질문") as HTMLTextAreaElement).value).toBe(cdoc.text);
    const box = screen.getByRole("checkbox", { name: /D-3001/ }) as HTMLInputElement;
    expect(box.checked).toBe(true);
    expect(posted).toHaveLength(0);
    // 사람이 고쳐서 보낸다
    fireEvent.change(screen.getByLabelText("질문"), { target: { value: "첨부 문서의 일정만 알려 주세요." } });
    fireEvent.click(screen.getByRole("button", { name: "보내기" }));
    await screen.findByTestId("result");
    expect(posted[0]?.body).toMatchObject({ text: "첨부 문서의 일정만 알려 주세요.", docs: ["D-3001"] });
  });

  it("글자 수 상한을 넘으면 보내지 않는다", async () => {
    mockTerm({ ...INFO, limits: { text_chars: 10, docs: 3 } }, () => ({ body: PASS }));
    render(<App />);
    await screen.findByTestId("token-state");
    fireEvent.change(await screen.findByLabelText("질문"), { target: { value: "가".repeat(11) } });
    expect(screen.getByText("11 / 10자")).toBeTruthy();
    expect((screen.getByRole("button", { name: "보내기" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("진행 단계는 결과가 오기 전에는 '처리 중'만, 결과가 오면 멈춘 곳을 칠한다", () => {
    expect(progressSteps(null, true).every((s) => s.result === "busy")).toBe(true);
    expect(progressSteps(null, false).every((s) => s.result === "idle")).toBe(true);
    const pass = progressSteps(PASS);
    expect(pass.map((s) => s.result)).toEqual(["pass", "pass", "pass", "pass", "pass"]);
    const sendFail = progressSteps({
      ...BLOCK,
      stages: ALL.map((stage) => ({ stage, result: stage === "send" ? "error" : ["import", "deliver"].includes(stage) ? "not_reached" : "pass", codes: [] })),
    });
    expect(sendFail.map((s) => s.result)).toEqual(["pass", "pass", "error", "not_reached", "not_reached"]);
  });
});
