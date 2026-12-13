// 업무 단말 화면: 모델 응답을 HTML 로 해석하지 않고, 판정 위치·코드 설명·반입 라벨을 보이며, 토큰이 없거나 만료면 안내하고,
// 로그인하지 않았으면 로그인 칸을 보이고 보내기를 막고, 예시 버튼은 입력창만 채운다(보내지 않는다). 템플릿은 정해진 칸 값만.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { App, LOGIN_MESSAGE, TOKEN_MESSAGE, progressSteps } from "../termui/src/App";
import type { Answer, TermInfo } from "../termui/src/api";
import { EXAMPLES } from "../termui/src/examples";

const INFO: TermInfo = {
  terminal: "TERM…",
  token: { state: "ok", expires_at: 4102444800 },
  login: { mode: "test-issuer", accounts: ["lab-user", "lab-experimenter"] },
  session: { state: "ok", account: "lab-user", expires_at: 4102444800, experimenter: false },
  templates: [
    { id: "TPL-FREE-01", title: "자유 질문", docs: "none", slots: [] },
    { id: "TPL-QA-DOC-01", title: "자료 근거 질의응답", docs: "required", slots: [] },
    {
      id: "TPL-SUMMARY-01",
      title: "자료 요약",
      docs: "required",
      slots: [
        { name: "length", values: ["3문장", "5문장", "한 문단"] },
        { name: "lang", values: ["한국어로", "영어로"] },
      ],
    },
  ],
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
  label: { grade: "S", basis: "inherit_request", floor_after: "S", turn_ref: "abcdef012345…" },
  template: "TPL-FREE-01",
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
  label: null,
};

interface Posted {
  body: Record<string, unknown>;
  credentials?: RequestCredentials;
}

interface LoginLog {
  posted: Posted[];
  logins: Record<string, unknown>[];
}

function mockTerm(
  info: TermInfo,
  onAsk: (body: Record<string, unknown>) => { status?: number; body: unknown },
  onLogin?: (body: Record<string, unknown>) => { status?: number; body: unknown },
): Posted[] & LoginLog {
  const posted = [] as unknown as Posted[] & LoginLog;
  posted.posted = posted;
  posted.logins = [];
  let current = info;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(String(input), "http://term.test").pathname;
      let status = 200;
      let body: unknown;
      if (path === "/api/info") body = current;
      else if (path === "/api/login" && init?.method === "POST") {
        const sent = JSON.parse(String(init.body)) as Record<string, unknown>;
        posted.logins.push(sent);
        const r = onLogin ? onLogin(sent) : { body: { session: { state: "ok", account: sent.account, expires_at: 4102444800, experimenter: false } } };
        status = r.status ?? 200;
        body = r.body;
        if (status === 200) current = { ...current, session: (r.body as { session: TermInfo["session"] }).session };
      } else if (path === "/api/logout" && init?.method === "POST") {
        current = { ...current, session: { state: "none", account: null, expires_at: null, experimenter: false } };
        body = { session: current.session };
      } else if (path === "/api/document" && init?.method === "POST") {
        const { doc_id } = JSON.parse(String(init.body));
        body = { ...info.documents.find((d) => d.doc_id === doc_id), text: HOSTILE };
      } else if (path === "/api/ask" && init?.method === "POST") {
        const sent = JSON.parse(String(init.body)) as Record<string, unknown>;
        posted.push({ body: sent, credentials: init.credentials });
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
    expect(posted[0]?.credentials).toBe("same-origin"); // 세션 쿠키만 같은 출처로
    const label = screen.getByTestId("response-label");
    expect(label.textContent).toContain("요청 등급 유지 · 하향 불가");
    expect(label.textContent).toContain("세션 최저 등급 S");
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
    expect(screen.queryByTestId("response-label")).toBeNull();
    const progress = screen.getByTestId("progress");
    expect(progress.querySelector('[data-step="gw"]')?.getAttribute("data-result")).toBe("block");
    expect(progress.querySelector('[data-step="cert"]')?.getAttribute("data-result")).toBe("not_reached");
    expect(progress.textContent).toContain("판정 위치: 게이트웨이 검사에서 차단");
  });

  it("토큰이 없으면 안내를 보이고, 로그인 전에는 보내기를 막는다", async () => {
    mockTerm({ ...INFO, token: { state: "missing", expires_at: null }, session: { state: "none", account: null, expires_at: null, experimenter: false } }, () => ({
      body: PASS,
    }));
    render(<App />);
    const banner = await screen.findByTestId("token-banner");
    expect(banner.textContent).toContain(TOKEN_MESSAGE);
    expect(screen.getByTestId("login")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("질문"), { target: { value: "질문" } });
    expect((screen.getByRole("button", { name: "보내기" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("보내는 사이 로그인이 만료되면(401) 다시 로그인하라고 안내한다", async () => {
    mockTerm(INFO, () => ({ status: 401, body: { error: { code: "login_required", message: LOGIN_MESSAGE } } }));
    render(<App />);
    await typeAndSend("질문");
    expect(await screen.findByText(LOGIN_MESSAGE, { selector: ".banner span" })).toBeTruthy();
  });

  it("로그인하지 않았으면 로그인 칸을 보이고, 로그인하면 비밀번호를 지우고 보낼 수 있다", async () => {
    const posted = mockTerm({ ...INFO, session: { state: "none", account: null, expires_at: null, experimenter: false } }, () => ({ body: PASS }));
    render(<App />);
    const form = await screen.findByTestId("login");
    fireEvent.change(screen.getByLabelText("질문"), { target: { value: "질문" } });
    expect((screen.getByRole("button", { name: "보내기" }) as HTMLButtonElement).disabled).toBe(true);
    const pw = within(form).getByLabelText("비밀번호") as HTMLInputElement;
    expect(pw.type).toBe("password");
    fireEvent.change(within(form).getByLabelText("계정"), { target: { value: "lab-experimenter" } });
    fireEvent.change(pw, { target: { value: "synthetic-pw" } });
    fireEvent.click(within(form).getByRole("button", { name: "로그인" }));
    await screen.findByTestId("session");
    expect(posted.logins).toEqual([{ account: "lab-experimenter", password: "synthetic-pw" }]);
    expect(screen.queryByTestId("login")).toBeNull();
    expect(document.body.innerHTML).not.toContain("synthetic-pw");
    fireEvent.click(screen.getByRole("button", { name: "보내기" }));
    await screen.findByTestId("result");
    fireEvent.click(screen.getByRole("button", { name: "로그아웃" }));
    expect(await screen.findByTestId("login")).toBeTruthy();
  });

  it("로그인 실패 문구를 그대로 보이고 비밀번호 칸을 비운다", async () => {
    mockTerm({ ...INFO, session: { state: "none", account: null, expires_at: null, experimenter: false } }, () => ({ body: PASS }), () => ({
      status: 401,
      body: { error: { code: "login_failed", message: "계정 또는 비밀번호를 확인하세요." } },
    }));
    render(<App />);
    const form = await screen.findByTestId("login");
    const pw = within(form).getByLabelText("비밀번호") as HTMLInputElement;
    fireEvent.change(pw, { target: { value: "wrong" } });
    fireEvent.click(within(form).getByRole("button", { name: "로그인" }));
    expect(await within(form).findByText(/계정 또는 비밀번호를 확인하세요/)).toBeTruthy();
    expect(pw.value).toBe("");
  });

  it("템플릿을 고르면 정해진 칸 값만 보내고, 자료 조건이 안 맞으면 보내지 않는다", async () => {
    const posted = mockTerm(INFO, () => ({ body: PASS }));
    render(<App />);
    await screen.findByText("대외비 시험 문서(합성)");
    fireEvent.change(screen.getByLabelText("템플릿"), { target: { value: "TPL-SUMMARY-01" } });
    fireEvent.change(screen.getByLabelText("질문"), { target: { value: "일정 위주로" } });
    expect(screen.getByText("이 템플릿을 쓰려면 자료를 한 개 이상 첨부하세요.")).toBeTruthy();
    expect((screen.getByRole("button", { name: "보내기" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("checkbox", { name: /D-1001/ }));
    fireEvent.change(screen.getByLabelText("언어"), { target: { value: "영어로" } });
    fireEvent.click(screen.getByRole("button", { name: "보내기" }));
    await screen.findByTestId("result");
    expect(posted[0]?.body).toMatchObject({ template: "TPL-SUMMARY-01", slots: { length: "3문장", lang: "영어로" }, docs: ["D-1001"] });
  });

  it("예시 버튼은 입력창(과 자료·신고 등급)만 채우고 보내지 않는다", async () => {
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

describe("분할 시연 업무 단말", () => {
  // Use the same reader the native webview injects. Keep the login form and unsent drafts out of this contract.
  const selection = readFileSync(resolve(import.meta.dirname, "../../desktop/sdpn-console/src-tauri/src/vm_selection.js"), "utf8");
  const selected = new Function("document", "location", "return (\n" + selection + "\n)")(
    document, { href: "http://127.0.0.1:8090/?panel=1" },
  );
  beforeEach(() => {
    const url = window.location.href;
    window.history.replaceState(null, "", "?panel=1");
    return () => window.history.replaceState(null, "", url);
  });

  it("예시와 등록 자료를 같은 단말 API로 보내며 한글 조합 중 Enter와 Shift+Enter는 전송하지 않는다", async () => {
    const posted = mockTerm(INFO, () => ({ body: PASS }));
    render(<App />);
    await screen.findByTestId("session");
    const box = screen.getByLabelText("질문") as HTMLTextAreaElement;
    fireEvent.click(screen.getByRole("button", { name: "정상 질문(한국어)" }));
    const text = box.value;
    expect(text).toBe(EXAMPLES.find((ex) => ex.id === "ko")?.text);
    fireEvent.change(screen.getByLabelText("신고 등급"), { target: { value: "S" } });
    fireEvent.change(screen.getByLabelText("요청 목적지"), { target: { value: "int-ai" } });
    fireEvent.click(screen.getByRole("button", { name: "첨부" }));
    fireEvent.click(screen.getByRole("checkbox", { name: /D-1001/ }));
    fireEvent.keyDown(box, { key: "Enter", isComposing: true });
    fireEvent.keyDown(box, { key: "Enter", keyCode: 229 });
    fireEvent.keyDown(box, { key: "Enter", shiftKey: true });
    fireEvent.keyDown(box, { key: "Enter", repeat: true });
    expect(posted).toHaveLength(0);
    fireEvent.keyDown(box, { key: "Enter" });
    expect((await screen.findByTestId("answer")).textContent).toBe(HOSTILE);
    expect(posted).toHaveLength(1);
    expect(posted[0]).toEqual({
      credentials: "same-origin",
      body: { text, docs: ["D-1001"], declare: "S", model: "int-ai", transport: "ohttp" },
    });
    expect(box.value).toBe("");
    expect(screen.getByRole("region", { name: /지난 질의/ }).textContent).toContain(text);
    fireEvent.change(box, { target: { value: "전송 전 초안" } });
    expect(selected(false)).toBe("0123456789ab");
    expect(selected(true)).toEqual({ id: "0123456789ab", action: "PASS", docs: ["D-1001"], question: text, answer: HOSTILE });
  });

  it("본문을 안전하게 열고 첨부한 뒤 이력에서 다시 열어도 질문은 한 번만 전송한다", async () => {
    const posted = mockTerm(INFO, () => ({ body: PASS }));
    render(<App />);
    await screen.findByTestId("session");
    fireEvent.click(screen.getByRole("button", { name: "등록 자료 보기" }));
    const doc = INFO.documents[0]!;
    fireEvent.click(screen.getByRole("button", { name: doc.title + " 보기" }));
    const dialog = await screen.findByRole("dialog");
    await within(dialog).findByText(HOSTILE);
    expect(dialog.querySelector("img,script")).toBeNull();
    expect(posted).toHaveLength(0);
    fireEvent.click(within(dialog).getByRole("button", { name: "질문에 첨부" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "선택 완료" }));
    fireEvent.change(screen.getByLabelText("질문"), { target: { value: "요약" } });
    fireEvent.click(screen.getByRole("button", { name: "전송" }));
    await screen.findByTestId("answer");
    expect(posted[0]!.body.docs).toEqual([doc.doc_id]);
    expect(JSON.stringify(posted[0])).not.toContain(HOSTILE);
    fireEvent.click(document.querySelector<HTMLButtonElement>(".tu-request .tu-open")!);
    fireEvent.keyDown(await screen.findByRole("dialog"), { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(posted).toHaveLength(1);
  });

  it.each(["gpt2", "gemma-3-270m-it"])("외부 AI 모델 %s 지정은 내부 경로에 전파하지 않는다", async (id) => {
    const posted = mockTerm({ ...INFO, external_models: ["gemma-3-270m-it", "gpt2"] }, () => ({ body: { ...PASS, model_id: id } }));
    render(<App />);
    await screen.findByTestId("session");
    fireEvent.change(screen.getByLabelText("모델"), { target: { value: id } });
    const submit = () => {
      fireEvent.change(screen.getByLabelText("질문"), { target: { value: "자료 안내" } });
      fireEvent.click(screen.getByRole("button", { name: "전송" }));
    };
    submit();
    expect((await screen.findByTestId("answer-model")).textContent).toContain(id);
    expect(posted[0]!.body.external_model).toBe(id);
    fireEvent.change(screen.getByLabelText("요청 목적지"), { target: { value: "int-ai" } });
    expect(screen.queryByLabelText("모델")).toBeNull();
    submit();
    await waitFor(() => expect(posted).toHaveLength(2));
    expect(posted[1]!.body).not.toHaveProperty("external_model");
  });

  it("서버 상한인 4건을 고른 뒤 하나를 교체하면 최종 선택한 4건만 전송한다", async () => {
    const documents = Array.from({ length: 5 }, (_, i) => ({
      doc_id: `D-${1001 + i}`, title: `공개 자료 ${i + 1}`, grade: "O" as const,
    }));
    const posted = mockTerm({ ...INFO, documents, limits: { ...INFO.limits, docs: 4 } }, () => ({ body: PASS }));
    render(<App />);
    await screen.findByTestId("session");
    fireEvent.click(screen.getByRole("button", { name: "첨부" }));
    const boxes = screen.getAllByRole("checkbox") as HTMLInputElement[];
    expect(boxes).toHaveLength(5);
    for (const box of boxes.slice(0, 4)) fireEvent.click(box);
    expect(screen.getByText("선택 4건 · 최대 4건 · 등록 5건")).toBeTruthy();
    expect(boxes.map((box) => box.disabled)).toEqual([false, false, false, false, true]);
    const removed = screen.getByRole("checkbox", { name: /D-1002/ }) as HTMLInputElement;
    const added = screen.getByRole("checkbox", { name: /D-1005/ }) as HTMLInputElement;
    fireEvent.click(removed);
    expect(added.disabled).toBe(false);
    fireEvent.click(added);
    expect(removed.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("질문"), { target: { value: "선택한 문서를 요약해 주세요." } });
    fireEvent.click(screen.getByRole("button", { name: "전송" }));
    await screen.findByTestId("answer");
    expect(posted).toHaveLength(1);
    expect(posted[0]?.body.docs).toEqual(["D-1001", "D-1003", "D-1004", "D-1005"]);
  });

  it("로그인 전에는 전송을 막고 로그아웃 후 이전 질의와 입력 초안을 비운다", async () => {
    const posted = mockTerm({ ...INFO, session: { state: "none", account: null, expires_at: null, experimenter: false } }, () => ({ body: BLOCK }));
    render(<App />);
    const form = await screen.findByTestId("login");
    expect((screen.getByRole("button", { name: "전송" }) as HTMLButtonElement).disabled).toBe(true);
    expect(selected(true)).toBeNull();
    const signIn = async (f: HTMLElement) => {
      fireEvent.change(within(f).getByLabelText("비밀번호"), { target: { value: "synthetic-pw" } });
      fireEvent.click(within(f).getByRole("button", { name: "로그인" }));
      await screen.findByTestId("session");
    };
    await signIn(form);
    fireEvent.click(screen.getByRole("button", { name: "C 등급 자료 첨부" }));
    fireEvent.click(screen.getByRole("button", { name: "전송" }));
    expect((await screen.findByTestId("result")).getAttribute("data-action")).toBe("BLOCK");
    expect(posted[0]?.body.docs).toEqual(["D-3001"]);
    expect(selected(true)).toMatchObject({ action: "BLOCK", docs: ["D-3001"], answer: null });
    fireEvent.change(screen.getByLabelText("질문"), { target: { value: "전송 전 초안" } });
    fireEvent.click(screen.getByRole("button", { name: "로그아웃" }));
    await signIn(await screen.findByTestId("login"));
    expect((screen.getByLabelText("질문") as HTMLTextAreaElement).value).toBe("");
    expect(screen.queryByRole("region", { name: /지난 질의/ })).toBeNull();
    expect(screen.queryByTestId("result")).toBeNull();
  });
});
