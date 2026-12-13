// 업무 단말 화면의 HTTP 경로. 같은 단말의 termui 서버(/api/info, /api/ask)만 부른다.
// 질문은 termui 서버가 기존 Terminal 클라이언트로 게이트웨이에 보낸다(이 화면이 게이트웨이나 노드를 직접 부르지 않는다).
// 응답은 JSON 으로만 읽고, 모델 응답은 화면에서 텍스트로만 보인다(HTML 로 해석하지 않는다).

export type Declare = "O" | "S" | "C" | "none";

export interface TermInfo {
  terminal: string | null;
  token: { state: "ok" | "missing" | "expired" | "invalid"; expires_at: number | null };
  experimenter: boolean;
  destinations: { model: string; label: string }[];
  documents: { doc_id: string; title: string; grade: "O" | "S" | "C" | null }[];
  declares: Declare[];
  transports: { id: string; label: string }[];
  model_display: boolean;
  limits: { text_chars: number; docs: number };
}

export interface StageResult {
  stage: string;
  result: string;
  codes: string[];
}

export interface Answer {
  action: "PASS" | "BLOCK" | "HOLD" | string;
  action_ko: string;
  codes: string[];
  explain: { code: string; stage: string; action: string; meaning: string; control_id: string }[];
  notices: string[];
  grade: string | null;
  stages: StageResult[];
  stopped_at: string | null;
  answer: string | null;
  model_id: string | null;
  elapsed_ms: number;
  gateway_ms: number | null;
  request_ref: string | null;
  transport: string | null;
  ohttp: boolean;
  experimental: boolean;
  evidence_check: string | null;
}

export interface Question {
  text: string;
  docs: string[];
  declare: Declare;
  model: string;
  transport: string;
}

export class TermError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }

  get tokenProblem(): boolean {
    return this.code.startsWith("token_");
  }
}

async function call<T>(path: "/api/info" | "/api/ask", init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, { ...init, credentials: "omit", cache: "no-store", redirect: "error" });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new TermError(0, "network", "업무 단말 화면 서버에 닿지 않는다");
  }
  const type = res.headers.get("content-type") ?? "";
  if (!type.toLowerCase().startsWith("application/json")) {
    throw new TermError(res.status, "not_json", `JSON 이 아닌 응답(HTTP ${res.status})`);
  }
  let data: unknown;
  try {
    data = JSON.parse(await res.text());
  } catch {
    throw new TermError(res.status, "not_json", "JSON 으로 읽을 수 없는 응답");
  }
  if (!res.ok) {
    const err = (data as { error?: { code?: unknown; message?: unknown } } | null)?.error;
    const code = typeof err?.code === "string" ? err.code : `http_${res.status}`;
    const message = typeof err?.message === "string" ? err.message : `HTTP ${res.status}`;
    throw new TermError(res.status, code, message);
  }
  return data as T;
}

export function getInfo(signal?: AbortSignal): Promise<TermInfo> {
  return call<TermInfo>("/api/info", { headers: { accept: "application/json" }, signal });
}

export function ask(q: Question): Promise<Answer> {
  return call<Answer>("/api/ask", {
    method: "POST",
    headers: { accept: "application/json", "content-type": "application/json" },
    body: JSON.stringify(q),
  });
}
