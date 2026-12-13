// 업무 단말 화면의 HTTP 경로. 같은 단말의 termui 서버(/api/info, /api/login, /api/logout, /api/ask)만 부른다.
// 질문은 termui 서버가 기존 Terminal 클라이언트로 게이트웨이에 보낸다(이 화면이 게이트웨이나 노드를 직접 부르지 않는다).
// 로그인은 계정·비밀번호를 termui 서버에 보내고, 서버가 토큰을 서버 쪽 세션에만 둔다. 화면은 토큰을 받지 않고
// 세션 쿠키(HttpOnly, SameSite=Strict, Path=/api)만 같은 출처로 주고받는다(credentials: same-origin).
// 응답은 JSON 으로만 읽고, 모델 응답은 화면에서 텍스트로만 보인다(HTML 로 해석하지 않는다).

export type Declare = "O" | "S" | "C" | "none";

export interface SessionView {
  state: "ok" | "none";
  account: string | null;
  expires_at: number | null;
  experimenter: boolean;
}

export interface TemplateInfo {
  id: string;
  title: string;
  docs: "none" | "required";
  slots: { name: string; values: string[] }[];
}

/** 반입 라벨(FR-VER-09): 응답 등급은 요청 등급을 그대로 잇는다(하향 금지). PASS 응답에만 있다. */
export interface ResponseLabel {
  grade: "O" | "S" | "C";
  basis: string;
  floor_after: string | null;
  turn_ref: string | null;
}

export interface TermInfo {
  terminal: string | null;
  token: { state: "ok" | "missing" | "expired" | "invalid"; expires_at: number | null };
  login: { mode: "keycloak" | "test-issuer"; accounts: string[] };
  session: SessionView;
  templates: TemplateInfo[];
  experimenter: boolean;
  destinations: { model: string; label: string }[];
  documents: { doc_id: string; title: string; grade: "O" | "S" | "C" | null }[];
  declares: Declare[];
  transports: { id: string; label: string }[];
  model_display: boolean;
  external_models?: string[];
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
  label: ResponseLabel | null;
  template: string | null;
  sdpn?: SdpnView | null;
  routed_dest?: string | null;
}

// SDPN 하이브리드 라우팅 결정(등급 + 단말 신뢰도 → 외부·내부·Restrict·격리). 원문 없음
export interface SdpnView {
  decision: string;
  reason_ko: string;
  route: "ext" | "int" | null;
  code: string | null;
  trust: number | null;
  level: "high" | "mid" | "low" | null;
}

export interface Question {
  text: string;
  docs: string[];
  declare: Declare;
  model: string;
  transport: string;
  external_model?: string;
  template?: string;
  slots?: Record<string, string>;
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

  get loginProblem(): boolean {
    return this.code === "login_required";
  }
}

type ApiPath = "/api/info" | "/api/ask" | "/api/login" | "/api/logout" | "/api/document";

async function call<T>(path: ApiPath, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, { ...init, credentials: "same-origin", cache: "no-store", redirect: "error" });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new TermError(0, "network", "업무 단말에 연결할 수 없습니다.");
  }
  const type = res.headers.get("content-type") ?? "";
  if (!type.toLowerCase().startsWith("application/json")) {
    throw new TermError(res.status, "not_json", `JSON 이 아닌 응답(HTTP ${res.status})`);
  }
  let data: unknown;
  try {
    data = JSON.parse(await res.text());
  } catch {
    throw new TermError(res.status, "not_json", "업무 단말에서 받은 응답을 읽을 수 없습니다.");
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

function post<T>(path: ApiPath, body: unknown): Promise<T> {
  return call<T>(path, {
    method: "POST",
    headers: { accept: "application/json", "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

export type RegisteredDocument = TermInfo["documents"][number];

export function previewDocument(docId: string, signal: AbortSignal) {
  return call<RegisteredDocument & { text: string }>("/api/document", {
    method: "POST",
    headers: { accept: "application/json", "content-type": "application/json" },
    body: JSON.stringify({ doc_id: docId }),
    signal,
  });
}

export function ask(q: Question): Promise<Answer> {
  return post<Answer>("/api/ask", q);
}

/** 비밀번호는 이 요청 본문으로만 보내고 화면 상태에 남기지 않는다(호출한 쪽이 입력값을 바로 지운다). */
export function login(account: string, password: string): Promise<{ session: SessionView }> {
  return post<{ session: SessionView }>("/api/login", { account, password });
}

export function logout(): Promise<{ session: SessionView }> {
  return post<{ session: SessionView }>("/api/logout", {});
}
