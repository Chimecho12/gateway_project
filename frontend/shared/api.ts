// 화면이 쓰는 유일한 HTTP 경로. control(관리망) 관리 API /admin/*(정본) 또는 /v1/*(옛 경로·pathmon 중계)만 부른다.
// 응답은 JSON 으로만 읽고(HTML 로 해석하지 않음), 원문·식별자 원값 필드가 하나라도 있으면 그리지 않는다.
import { clearToken, getToken } from "./auth";

/** 이 이름의 필드가 응답 어디에든 있으면 원문(또는 식별자 원값)이 섞인 것으로 보고 거부한다. */
export const RAW_FIELDS: ReadonlySet<string> = new Set([
  "messages",
  "content",
  "prompt",
  "text",
  "texts",
  "raw",
  "raw_text",
  "body",
  "user_text",
  "plaintext",
  "readable_text_seen",
  "preview",
  "rendered_user",
  "choices",
  "first_bytes_hex",
  "matched_text",
  "snippet",
  "sub",
  "terminal_id",
  "user_id",
  "request_id",
]);

export function findRawFields(value: unknown, path = "$", out: string[] = [], depth = 0): string[] {
  if (depth > 32 || out.length >= 20) return out;
  if (Array.isArray(value)) {
    value.forEach((v, i) => findRawFields(v, `${path}[${i}]`, out, depth + 1));
  } else if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      if (RAW_FIELDS.has(k)) out.push(`${path}.${k}`);
      findRawFields(v, `${path}.${k}`, out, depth + 1);
    }
  }
  return out;
}

export type ApiErrorKind = "auth" | "forbidden" | "not_found" | "upstream" | "not_json" | "raw_fields" | "http" | "network" | "bad_path";

export class ApiError extends Error {
  readonly kind: ApiErrorKind;
  readonly status: number;
  readonly code: string | null;

  constructor(kind: ApiErrorKind, status: number, message: string, code: string | null = null) {
    super(message);
    this.kind = kind;
    this.status = status;
    this.code = code;
  }
}

function errorFrom(status: number, data: unknown): ApiError {
  const err = (data as { error?: unknown } | null)?.error;
  let code: string | null = null;
  let message = `HTTP ${status}`;
  if (typeof err === "string") {
    code = err;
    message = err;
  } else if (err && typeof err === "object") {
    const e = err as { code?: unknown; message?: unknown; reason?: unknown };
    code = typeof e.code === "string" ? e.code : null;
    message = [code, typeof e.message === "string" ? e.message : null, typeof e.reason === "string" ? e.reason : null].filter(Boolean).join(": ");
  }
  if (status === 401) return new ApiError("auth", status, message || "인증 정보가 없거나 만료되었습니다.", code);
  if (status === 403) return new ApiError("forbidden", status, message || "권한 없음", code);
  if (status === 404) return new ApiError("not_found", status, message || "없음", code);
  if (status === 502) return new ApiError("upstream", status, message || "연결된 서비스에서 응답하지 않습니다.", code);
  return new ApiError("http", status, message, code);
}

export interface RequestOptions {
  method?: "GET" | "POST";
  body?: unknown;
  signal?: AbortSignal;
  /** 앞서 받은 ETag. 주면 If-None-Match 로 보내고, 서버가 304 면 본문 없이 끝난다(apiGetConditional). */
  etag?: string | null;
}

/** 조건부 읽기 결과. notModified 면 data 는 null 이고 화면은 앞서 받은 자료를 그대로 쓴다. */
export interface Conditional<T> {
  data: T | null;
  etag: string | null;
  notModified: boolean;
}

export async function apiRequest<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const r = await exchange<T>(path, { ...opts, etag: null });
  return r.data as T;
}

/** 같은 자료를 자주 다시 읽는 화면용(관제 1~3초 주기). 서버가 바뀐 것이 없다고 하면(304) 본문을 받지 않는다. */
export function apiGetConditional<T>(path: string, etag: string | null, signal?: AbortSignal): Promise<Conditional<T>> {
  return exchange<T>(path, { signal, etag });
}

function checkPath(path: string): void {
  if (!/^\/(?:v1|admin)\/[A-Za-z0-9/_.?=&%-]*$/.test(path) || path.includes("..")) {
    throw new ApiError("bad_path", 0, `허용하지 않는 경로: ${path}`);
  }
}

/** 내려받기 결과. sha256 은 서버가 x-n2sf-export-sha256 으로 알려 준 파일 해시(화면에 보여 대조용). */
export interface Download {
  blob: Blob;
  filename: string;
  sha256: string | null;
}

/**
 * 증적 내보내기 같은 첨부 파일 받기(FR-LOG-07). JSON 이 아닌 파일(CSV)도 받으므로 본문을 해석하지 않고 Blob 으로만 넘긴다.
 * 서버가 attachment 로 보낸 응답만 받는다. 오류 응답은 JSON 으로 읽어 같은 ApiError 로 바꾼다.
 */
export async function apiDownload(path: string): Promise<Download> {
  checkPath(path);
  const headers: Record<string, string> = {};
  const token = getToken();
  if (token) headers.authorization = `Bearer ${token}`;
  let res: Response;
  try {
    res = await fetch(path, { method: "GET", headers, credentials: "omit", cache: "no-store", redirect: "error" });
  } catch {
    throw new ApiError("network", 0, "서버에 연결할 수 없습니다.");
  }
  if (!res.ok) {
    let data: unknown = null;
    try {
      data = JSON.parse(await res.text());
    } catch {
      data = null;
    }
    const err = errorFrom(res.status, data);
    if (err.kind === "auth") clearToken();
    throw err;
  }
  const disposition = res.headers.get("content-disposition") ?? "";
  const m = /^attachment; filename="(n2sf-evidence-[0-9TZ]+\.(?:json|csv))"$/.exec(disposition);
  if (!m?.[1]) throw new ApiError("http", res.status, "응답에 내려받을 파일이 없습니다.");
  return { blob: await res.blob(), filename: m[1], sha256: res.headers.get("x-n2sf-export-sha256") };
}

/** 받은 Blob 을 파일로 저장하게 한다. 임시 주소는 바로 거둔다(revokeObjectURL). */
export function saveDownload(d: Download): void {
  const url = URL.createObjectURL(d.blob);
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = d.filename;
    a.rel = "noopener";
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    URL.revokeObjectURL(url);
  }
}

async function exchange<T>(path: string, opts: RequestOptions): Promise<Conditional<T>> {
  checkPath(path);
  const headers: Record<string, string> = { accept: "application/json" };
  const token = getToken();
  if (token) headers.authorization = `Bearer ${token}`;
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  if (opts.etag) headers["if-none-match"] = opts.etag;
  let res: Response;
  try {
    res = await fetch(path, {
      method: opts.method ?? "GET",
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      signal: opts.signal,
    });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new ApiError("network", 0, "서버에 연결할 수 없습니다.");
  }
  if (res.status === 304 && opts.etag) {
    return { data: null, etag: res.headers.get("etag") ?? opts.etag, notModified: true };
  }
  const type = res.headers.get("content-type") ?? "";
  if (!type.toLowerCase().startsWith("application/json")) {
    throw new ApiError(res.ok ? "not_json" : errorFrom(res.status, null).kind, res.status, "응답이 JSON 형식이 아니어서 표시할 수 없습니다.");
  }
  let data: unknown;
  try {
    data = JSON.parse(await res.text());
  } catch {
    throw new ApiError("not_json", res.status, "서버의 JSON 응답을 읽을 수 없습니다.");
  }
  if (!res.ok) {
    const err = errorFrom(res.status, data);
    if (err.kind === "auth") clearToken();
    throw err;
  }
  const raw = findRawFields(data);
  if (raw.length) {
    throw new ApiError("raw_fields", res.status, "원문이 포함된 응답은 표시할 수 없습니다.");
  }
  return { data: data as T, etag: res.headers.get("etag"), notModified: false };
}

export function apiGet<T>(path: string, signal?: AbortSignal): Promise<T> {
  return apiRequest<T>(path, { signal });
}

export function apiPost<T>(path: string, body?: unknown): Promise<T> {
  return apiRequest<T>(path, { method: "POST", body });
}

/** 화면에 보일 오류 문장. 관제가 멈춰도 판정 경로와는 무관하다는 점을 함께 적는다(IF-UI-03). */
export function describeError(e: unknown): string {
  if (!(e instanceof ApiError)) return "알 수 없는 오류";
  switch (e.kind) {
    case "auth":
      return "관리자 인증 정보가 없거나 만료되었습니다. 토큰을 다시 입력하세요.";
    case "forbidden":
      return e.code === "GOV-POL-01" ? "작성자는 직접 승인할 수 없습니다. 다른 관리자가 승인해야 합니다." : `이 작업을 수행할 권한이 없습니다. (${e.message})`;
    case "not_found":
      return "자료를 찾을 수 없습니다. 관리자 전용 자료는 관리망에서 확인하세요.";
    case "upstream":
      return "관제 데이터를 불러오지 못했습니다. 게이트웨이의 요청 처리 상태는 별도로 확인하세요.";
    case "raw_fields":
      return e.message;
    case "not_json":
      return e.message;
    case "network":
      return "서버에 연결할 수 없습니다. 연결 상태를 확인하세요.";
    default:
      return e.message;
  }
}
