import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, expect, it } from "vitest";

const html = readFileSync(resolve(import.meta.dirname, "../../lab/tools/test_mode_termui.html"), "utf8");
const flush = () => new Promise<void>((done) => setTimeout(done, 0));

/** Both the Windows app and the standalone test server use this exact template. */
async function terminal(models: string[], attachments?: Promise<Response>) {
  const frame = document.body.appendChild(document.createElement("iframe"));
  const doc = frame.contentDocument!;
  const win = frame.contentWindow!;
  const page = new DOMParser().parseFromString(html, "text/html");
  const source = page.querySelector("script")!.textContent;
  doc.body.replaceWith(page.body);
  const get = <T extends HTMLElement = HTMLButtonElement>(selector: string) => doc.querySelector<T>(selector)!;
  const names = new Set(Array.from(doc.querySelectorAll<HTMLElement>("[data-attach]")).flatMap((b) => b.dataset.attach!.split("|")));
  const samples = [...names].map((name) => ({ name, title: name, grade: name[0], chars: 4, text: "예시 본문", basis: "등록 자료" }));
  const requests: Record<string, unknown>[] = [];
  let reply: (value: Response) => void = () => {};
  const fetch = async (path: string, init: RequestInit) => {
    if (path === "/test/models") return Response.json({ models });
    if (path === "/test/attachments") return attachments ?? Response.json({ samples });
    if (path !== "/test/submit") throw new Error("Unexpected call");
    requests.push(JSON.parse(String(init.body)));
    return new Promise<Response>((done) => { reply = done; });
  };
  new Function("window", "document", "fetch", source)(win, doc, fetch);
  await flush();
  return { doc, get, requests, answer: (r: Response) => reply(r) };
}

afterEach(() => { document.body.replaceChildren(); });

it.each([
  [200, "등록된 예시 파일이 없습니다."],
  [503, "예시 파일을 불러오지 못했습니다."],
] as const)("예시 파일을 불러오는 동안과 응답 후의 안내를 구분한다 (%i)", async (status, expected) => {
  let finish!: (r: Response) => void;
  const { get, requests } = await terminal([], new Promise<Response>((resolve) => { finish = resolve; }));
  get("#attachBtn").click();
  expect(get("#sampleList").textContent).toContain("예시 파일을 불러오는 중입니다.");
  finish(Response.json({ samples: [] }, { status }));
  await flush();
  expect(get("#sampleList").textContent).toContain(expected);
  expect(get("#pickLocal").disabled).toBe(false);
  expect(get(".chip[data-attach]").disabled).toBe(true);
  expect(requests).toHaveLength(0);
});

it("등록 자료와 모델을 함께 전송하고, 응답 대기 중에는 중복 전송을 막는다", async () => {
  const { get, requests, answer, doc } = await terminal(["gemma3:270m", "gpt2:latest"]);
  const select = get<HTMLSelectElement>("#externalModel");
  expect([...select.options].filter((o) => !o.disabled).map((o) => o.value)).toEqual(["", "gemma-3-270m-it", "gpt2"]);
  expect(doc.querySelectorAll(".chip:enabled")).toHaveLength(8);
  select.value = "gpt2";
  get(".chip[data-attach]").click();
  expect(requests[0]?.external_model).toBe("gpt2");
  expect(requests[0]?.attachments).toHaveLength(3);
  expect(get("#sendBtn").disabled).toBe(true);
  expect(doc.querySelectorAll(".msg.wait[role=status] .dots i")).toHaveLength(3);
  get("#prompt").dispatchEvent(new KeyboardEvent("keydown", { key: "Enter" }));
  expect(requests).toHaveLength(1);
  answer(Response.json({ ok: true, decision: { decision: "ALLOW_INT", codes: ["S-INT"] },
    model_answer: { delivered: true, backend: "ollama", model: "int-ai", text: "<b>본문</b>" } }));
  await flush();
  expect(doc.querySelector(".msg.wait")).toBeNull();
  expect(get(".ans-body").textContent).toBe("<b>본문</b>");
  expect(get(".ans-body").children).toHaveLength(0);
  expect(get("#sendBtn").disabled).toBe(false);
});

it("설치되지 않은 모델은 비활성화하고, 내부 AI 요청과 실패 후 초안을 보존한다", async () => {
  const { get, requests, answer } = await terminal(["gemma3:270m"]);
  const select = get<HTMLSelectElement>("#externalModel");
  expect(select.querySelector<HTMLOptionElement>("[value=gpt2]")!.disabled).toBe(true);
  select.value = "gemma-3-270m-it";
  const target = get<HTMLSelectElement>("#target");
  target.value = "int";
  target.dispatchEvent(new Event("change"));
  expect(select.parentElement!.hidden).toBe(true);
  get("#attachBtn").click();
  get("#sampleList .menu-item").click();
  get("#menuDone").click();
  const prompt = get<HTMLTextAreaElement>("#prompt");
  prompt.value = "문서를 요약해 주세요.";
  prompt.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", isComposing: true }));
  expect(requests).toHaveLength(0);
  get("#sendBtn").click();
  expect(requests[0]).not.toHaveProperty("external_model");
  expect(requests[0]?.attachments).toHaveLength(1);
  answer(Response.json({ error: { message: "실패" } }, { status: 400 }));
  await flush();
  expect(prompt.value).toBe("문서를 요약해 주세요.");
  expect(get("#attTray").textContent).toContain("O_");
  expect(get("#sendBtn").disabled).toBe(false);
});
