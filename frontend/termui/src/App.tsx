// 업무 단말 화면(시연). 사람이 화면에서 계정으로 로그인하고(FR-OPS-07), 그 자리에서 입력한 질문을 termui 서버로 보내면
// 서버가 기존 Terminal 클라이언트로 게이트웨이(내용 판정은 dlp-svc)를 거쳐 받은 판정·코드·설명·모델 응답·반입 라벨·걸린 시간을
// 보인다. 미리 만든 결과가 아니다. 비밀번호는 로그인 요청에만 쓰고 바로 지운다. 토큰은 화면에 오지 않는다.
// 모델 응답은 React 텍스트로만 그린다(HTML 해석 없음). 지난 질의는 이 탭의 메모리에만 있고 새로 고치면 사라진다.
import { type FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ErrorBanner, ExperimentBanner } from "../../shared/components/Banner";
import { CodeBadge } from "../../shared/components/CodeBadge";
import { GradeMark } from "../../shared/components/GradeMark";
import { toneOfAction } from "../../shared/codes";
import { modelLabel } from "../../shared/models";
import { type Answer, type Declare, type Question, type StageResult, type TemplateInfo, type TermInfo, TermError, ask, getInfo, login, logout } from "./api";
import { DocumentPreview, Waiting } from "./Documents";
import { EXAMPLES, type Example } from "./examples";

export const TOKEN_MESSAGE = "인증 정보가 없거나 만료되었습니다.";
export const LOGIN_MESSAGE = "세션이 만료되었습니다. 다시 로그인하세요.";
const AUTO = "auto";
const SLOT_LABEL: Record<string, string> = { length: "분량", lang: "언어", dept_code: "부서 코드", year: "연도" };
const BASIS_LABEL: Record<string, string> = { inherit_request: "요청 등급 유지 · 하향 불가" };
const INFO_POLL = 10000;
const DECLARE_LABEL: Record<Declare, string> = { O: "O 공개", S: "S 민감", C: "C 기밀", none: "선언 안 함" };
const ACTION_LABEL: Record<string, string> = { PASS: "허용", BLOCK: "차단", HOLD: "보류" };
const STOP = new Set(["block", "hold", "error"]);
const STEP_LABEL: Record<string, string> = { busy: "처리 중", idle: "대기", pass: "통과", block: "차단", hold: "보류", error: "오류", skipped: "건너뜀", not_reached: "도달 안 함" };

interface HistoryItem {
  id: number;
  at: number;
  question: string;
  docs: string[];
  answer: Answer | null;
  error: string | null;
}

/** 진행 표시 단계. 단말은 단계별 진행을 실시간으로 알 수 없으므로, 보내는 동안은 '처리 중'만 보이고 결과가 오면 판정 위치를 칠한다. */
export interface ProgressStep {
  key: string;
  name: string;
  result: string;
}

export function progressSteps(a: Answer | null, busy = false): ProgressStep[] {
  const waiting = busy ? "busy" : "idle";
  const pick = (names: string[]): StageResult[] => (a?.stages ?? []).filter((s) => names.includes(s.stage));
  const fold = (rows: StageResult[]): string => {
    const stop = rows.find((s) => STOP.has(s.result));
    if (stop) return stop.result;
    if (rows.some((s) => s.result !== "not_reached" && s.result !== "skipped")) return "pass";
    if (rows.some((s) => s.result === "skipped")) return "skipped";
    return "not_reached";
  };
  const gw = fold(pick(["auth", "posture", "format", "dlp"]));
  const cert = fold(pick(["certificate"]));
  const send = fold(pick(["send"]));
  const imp = fold(pick(["import"]));
  const node = imp === "not_reached" ? "not_reached" : "pass";
  const sendName = a && !a.ohttp ? `전송(${a.transport ?? "OHTTP 아님"})` : "OHTTP 전송";
  return [
    { key: "gw", name: "게이트웨이 검사", result: a ? gw : waiting },
    { key: "cert", name: "확인서", result: a ? cert : waiting },
    { key: "send", name: sendName, result: a ? send : waiting },
    { key: "node", name: "노드 처리", result: a ? node : waiting },
    { key: "import", name: "반입 검증", result: a ? imp : waiting },
  ];
}

function Progress({ answer, busy }: { answer: Answer | null; busy: boolean }) {
  const steps = progressSteps(busy ? null : answer, busy);
  const stopAt = steps.find((s) => STOP.has(s.result));
  return (
    <div className="tu-progress" aria-live="polite" data-testid="progress">
      <ol>
        {steps.map((s) => (
          <li key={s.key}>
            <span className={`tu-step tu-${s.result}`} data-step={s.key} data-result={s.result}>
              <span className="tu-step-name">{s.name}</span>
              <span className="tu-step-result">{STEP_LABEL[s.result] ?? s.result}</span>
            </span>
          </li>
        ))}
      </ol>
      <p className="tu-progress-note">
        {busy
          ? "처리 중…"
          : stopAt
            ? `판정 위치: ${stopAt.name}에서 ${STEP_LABEL[stopAt.result] ?? stopAt.result}`
            : answer
              ? "응답 검사를 통과했습니다."
              : ""}
      </p>
    </div>
  );
}

const SDPN_LABEL: Record<string, string> = {
  ALLOW_EXT: "허용(외부 AI)",
  ALLOW_INT: "허용(내부 AI)",
  RESTRICT_INT: "내부 AI로 전환",
  BLOCK: "차단",
  HOLD: "보류",
  QUARANTINE: "격리",
};
const LEVEL_TONE: Record<string, string> = { high: "ok", mid: "warn", low: "bad" };

function SdpnLine({ s, routed }: { s: NonNullable<Answer["sdpn"]>; routed: string | null }) {
  return (
    <p className="tu-label-line" data-testid="sdpn">
      <span className={`badge tone-${LEVEL_TONE[s.level ?? ""] ?? "warn"}`}>SDPN {SDPN_LABEL[s.decision] ?? s.decision}</span>{" "}
      {s.reason_ko}
      <span className="muted small">
        {" "}
        · 단말 신뢰도 {s.trust !== null ? s.trust.toFixed(2) : "-"}
        {routed ? ` · 처리 목적지 ${routed}` : ""}
        {s.code ? ` · ${s.code}` : ""}
      </span>
    </p>
  );
}

function ResultCard({ a }: { a: Answer }) {
  return (
    <section className="card tu-result" data-testid="result" data-action={a.action} aria-label="판정 결과">
      <div className="tu-result-head">
        <span className={`badge tu-verdict tone-${toneOfAction(a.action)}`}>
          {ACTION_LABEL[a.action] ?? a.action_ko}
        </span>
        <span className="tu-meta">
          소요 시간 <strong>{Math.round(a.elapsed_ms).toLocaleString("ko-KR")}ms</strong>
          {a.gateway_ms !== null ? ` (게이트웨이 ${Math.round(a.gateway_ms).toLocaleString("ko-KR")}ms)` : ""}
        </span>
        <span className={`badge tone-${a.ohttp ? "ok" : "warn"}`}>{a.ohttp ? "OHTTP 전송" : `전송 방식 · ${a.transport ?? "정보 없음"}`}</span>
        {a.grade ? (
          <span className="tu-meta">
            적용 등급 <GradeMark grade={a.grade} />
          </span>
        ) : null}
      </div>
      {a.experimental ? <ExperimentBanner reasons={["경로 비교용 정책을 적용했습니다."]} /> : null}
      {a.action === "PASS" && a.answer !== null ? (
        <div className="tu-answer-wrap">
          <h3 data-testid="answer-model" title={a.model_id ?? undefined}>
            모델 응답{a.model_id ? ` · ${modelLabel(a.model_id)}` : ""}
            {a.model_id && !modelLabel(a.model_id).includes(a.model_id) ? <span className="muted small mono tu-model-id"> ({a.model_id})</span> : null}
          </h3>
          <pre className="tu-answer" data-testid="answer">
            {a.answer}
          </pre>
        </div>
      ) : (
        <p className="tu-noanswer">{a.action === "PASS" ? "응답 본문 없음" : "모델 응답 없음"}</p>
      )}
      {a.sdpn ? <SdpnLine s={a.sdpn} routed={a.routed_dest ?? null} /> : null}
      {a.explain.length ? (
        <ul className="tu-codes" aria-label="판정 코드와 설명">
          {a.explain.map((e) => (
            <li key={e.code}>
              <CodeBadge code={e.code} />
              <span>{e.meaning}</span>
              <span className="muted small">
                {e.stage}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        null
      )}
      {a.notices.length ? (
        <ul className="tu-notices" aria-label="안내">
          {a.notices.map((n) => (
            <li key={n}>{n}</li>
          ))}
        </ul>
      ) : null}
      {a.action === "PASS" && a.label ? (
        <p className="tu-label-line" data-testid="response-label">
          응답 등급 <GradeMark grade={a.label.grade} /> {BASIS_LABEL[a.label.basis] ?? a.label.basis}
          <span className="muted small">
            {" "}
            · 세션 최저 등급 {a.label.floor_after ?? "-"} · 대화 번호 {a.label.turn_ref ?? "-"}
          </span>
        </p>
      ) : null}
      <p className="muted small">
        요청 참조값 {a.request_ref ?? "-"}
        {a.template ? ` · 템플릿 ${a.template}` : ""} · 처리 증거 {a.evidence_check ?? "-"}
      </p>
    </section>
  );
}

function LoginCard({ info, onDone }: { info: TermInfo; onDone: () => void }) {
  const [account, setAccount] = useState(info.login.accounts[0] ?? "lab-user");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy || !account.trim() || !password) return;
    const pw = password;
    setPassword("");
    setBusy(true);
    setError(null);
    try {
      await login(account.trim(), pw);
      onDone();
    } catch (err) {
      setError(err instanceof TermError ? (err.tokenProblem ? TOKEN_MESSAGE : `${err.message} (${err.code})`) : "알 수 없는 오류");
    } finally {
      setBusy(false);
    }
  };
  return (
    <form className="card tu-login" aria-label="로그인" onSubmit={(e) => void submit(e)} data-testid="login">
      <svg className="tu-lock" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true"><rect x="4" y="10" width="16" height="12" rx="3"/><path d="M7 10V7a5 5 0 0 1 10 0v3M12 15v3"/></svg>
      <h2>업무 단말 로그인</h2>
      <label className="tu-label">
        계정
        <input type="text" value={account} onChange={(e) => setAccount(e.target.value)} list="tu-accounts"
          autoComplete="username" autoCapitalize="none" spellCheck={false} maxLength={128} required />
        <datalist id="tu-accounts">
          {info.login.accounts.map((a) => <option key={a} value={a} />)}
        </datalist>
      </label>
      <label className="tu-label">
        비밀번호
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" maxLength={256} />
      </label>
      <button type="submit" className="btn btn-primary" disabled={busy || !account.trim() || !password}>
        {busy ? "로그인 중…" : "로그인"}
      </button>
      {error ? <ErrorBanner message={error} /> : null}
    </form>
  );
}

function templateProblem(t: TemplateInfo | undefined, docs: string[]): string | null {
  if (!t) return null;
  if (t.docs === "required" && docs.length === 0) return "이 템플릿을 쓰려면 자료를 한 개 이상 첨부하세요.";
  if (t.docs === "none" && docs.length > 0) return "이 템플릿에는 자료를 첨부할 수 없습니다.";
  return null;
}

export function App() {
  const panel = new URLSearchParams(window.location.search).get("panel") === "1";
  const [info, setInfo] = useState<TermInfo | null>(null);
  const [infoError, setInfoError] = useState<string | null>(null);

  const latest = useRef(0);
  const previousAccount = useRef<string | null>(null);
  const [sessionKey, setSessionKey] = useState(0);
  const loadInfo = useCallback((signal?: AbortSignal) => {
    const sequence = ++latest.current;
    getInfo(signal)
      .then((i) => {
        if (signal?.aborted || sequence !== latest.current) return;
        const account = i.session.state === "ok" ? i.session.account : null;
        if (previousAccount.current !== null && previousAccount.current !== account) setSessionKey((n) => n + 1);
        previousAccount.current = account;
        setInfo(i);
        setInfoError(null);
      })
      .catch((e: unknown) => {
        if (sequence !== latest.current || signal?.aborted || (e instanceof DOMException && e.name === "AbortError")) return;
        setInfoError(e instanceof TermError ? e.message : "업무 단말에 연결할 수 없습니다.");
      });
  }, []);

  useEffect(() => {
    const ctl = new AbortController();
    loadInfo(ctl.signal);
    const id = window.setInterval(() => loadInfo(), INFO_POLL);
    return () => {
      ctl.abort();
      window.clearInterval(id);
    };
  }, [loadInfo]);

  // 계정 전환이나 세션 만료 시 패널의 임시 입력과 이전 응답을 함께 비운다.
  const key = panel ? JSON.stringify([sessionKey, info?.session.state]) : sessionKey;
  const endSession = () => {
    previousAccount.current = null;
    setSessionKey((n) => n + 1);
    setInfo((prev) => prev && ({ ...prev, experimenter: false, session: { state: "none", account: null, expires_at: null, experimenter: false } }));
    loadInfo();
  };
  return <Terminal key={key} panel={panel} info={info} infoError={infoError} loadInfo={loadInfo} endSession={endSession} />;
}

interface TerminalProps {
  panel: boolean;
  info: TermInfo | null;
  infoError: string | null;
  loadInfo: () => void;
  endSession: () => void;
}

function Terminal({ panel, info, infoError, loadInfo, endSession }: TerminalProps) {
  const [signingOut, setSigningOut] = useState(false);
  const [drawer, setDrawer] = useState<"docs" | "options" | null>(null);
  const feed = useRef<HTMLDivElement>(null);
  const [text, setText] = useState("");
  const [docs, setDocs] = useState<string[]>([]);
  const [declare, setDeclare] = useState<Declare>("O");
  const [model, setModel] = useState("ext-ai");
  const [externalModel, setExternalModel] = useState(AUTO);
  const [previewId, setPreviewId] = useState<string | null>(null);
  const [transport, setTransport] = useState("ohttp");
  const [template, setTemplate] = useState(AUTO);
  const [slots, setSlots] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [shown, setShown] = useState<number | null>(null);
  const nextId = useRef(1);

  const limit = info?.limits.text_chars ?? 2000;
  const maxDocs = info?.limits.docs ?? 0;
  const chars = useMemo(() => [...text].length, [text]);
  const tokenOk = info?.token.state === "ok";
  const testIssuer = info?.login.mode !== "keycloak";
  const sessionOk = info?.session.state === "ok";
  const chosen = info?.templates.find((t) => t.id === template);
  const available = info?.external_models ?? [];
  const explicit = model === "ext-ai" && transport === "ohttp" && externalModel !== AUTO;
  const preview = info?.documents.find((doc) => doc.doc_id === previewId);
  const formProblem = explicit && !available.includes(externalModel)
    ? "선택한 모델을 사용할 수 없습니다. 다른 모델을 선택하세요."
    : info && docs.length > maxDocs
    ? `첨부는 최대 ${maxDocs}건입니다. 선택한 자료를 줄여 주세요.`
    : templateProblem(chosen, docs);
  const current = history.find((h) => h.id === shown) ?? null;
  const canSend = !busy && !signingOut && sessionOk && text.trim().length > 0 && chars <= limit && formProblem === null;

  useEffect(() => {
    if (feed.current) feed.current.scrollTop = 0;
  }, [shown, busy, sessionOk]);

  const pickTemplate = (id: string) => {
    setTemplate(id);
    const t = info?.templates.find((x) => x.id === id);
    setSlots(Object.fromEntries((t?.slots ?? []).map((s) => [s.name, s.values[0] ?? ""])));
  };

  const fill = (ex: Example) => {
    setDrawer(null);
    setText(ex.text);
    setDocs(ex.docs.filter((d) => info?.documents.some((x) => x.doc_id === d) ?? true));
    setDeclare(ex.declare);
    pickTemplate(AUTO);
    setError(null);
  };

  const signOut = async () => {
    if (busy || signingOut) return;
    setSigningOut(true);
    try {
      await logout();
      endSession();
    } catch {
      setSigningOut(false);
      setError("로그아웃을 확인하지 못했습니다. 연결 상태를 확인하고 다시 시도하세요.");
      loadInfo();
    }
  };

  const toggleDoc = (id: string) => setDocs((selected) => {
    if (selected.includes(id)) return selected.filter((x) => x !== id);
    return selected.length < maxDocs ? [...selected, id] : selected;
  });

  const send = async () => {
    if (!canSend) return;
    const q: Question = template === AUTO ? { text, docs, declare, model, transport } : { text, docs, declare, model, transport, template, slots };
    if (explicit) q.external_model = externalModel;
    const id = nextId.current++;
    setBusy(true);
    setError(null);
    setShown(null);
    setDrawer(null);
    try {
      const a = await ask(q);
      setHistory((h) => [{ id, at: Date.now(), question: text, docs, answer: a, error: null }, ...h].slice(0, 50));
      setShown(id);
      if (panel) {
        setText((draft) => draft === text ? "" : draft);
        setDocs((selected) => selected === docs ? [] : selected);
      }
    } catch (e) {
      const msg =
        e instanceof TermError ? (e.tokenProblem ? TOKEN_MESSAGE : e.loginProblem ? LOGIN_MESSAGE : `${e.message} (${e.code})`) : "알 수 없는 오류";
      setError(msg);
      setHistory((h) => [{ id, at: Date.now(), question: text, docs, answer: null, error: msg }, ...h].slice(0, 50));
      if (e instanceof TermError && (e.tokenProblem || e.loginProblem)) loadInfo();
    } finally {
      setBusy(false);
    }
  };

  const auth = (
    <>
      {infoError ? <ErrorBanner message={infoError} /> : null}
      {info && testIssuer && !tokenOk ? (
        <div className="banner banner-error tu-token" role="alert" data-testid="token-banner">
          <strong>{TOKEN_MESSAGE}</strong>
          <span>PC에서 인증 정보를 갱신하고 다시 로그인하세요.</span>
        </div>
      ) : null}
      {info && !sessionOk ? <LoginCard info={info} onDone={loadInfo} /> : null}
    </>
  );
  const presets = (
    <div className="tu-examples" role="group" aria-label="질문 예시">
      {EXAMPLES.map((ex) => (
        <button key={ex.id} type="button" className="btn" disabled={busy} onClick={() => fill(ex)} data-example={ex.id}>
          <span>{ex.label}</span>
          {!panel && <span className="tu-observed">이전 실행 · {ex.observed}</span>}
        </button>
      ))}
    </div>
  );
  const question = (
    <>
      <label className="tu-label" htmlFor="tu-text">
        질문
      </label>
      <textarea
        id="tu-text"
        value={text}
        onChange={(e) => setText(e.target.value)}
        maxLength={limit * 2}
        placeholder={panel ? (!info ? "업무 단말 정보를 불러오는 중입니다." : sessionOk ? "질문을 입력하세요" : "로그인 후 질문을 입력하세요") : "질문을 입력하거나 예시를 선택하세요."}
        onKeyDown={(e) => {
          if (!panel || e.key !== "Enter" || e.shiftKey || e.nativeEvent.isComposing || e.keyCode === 229) return;
          e.preventDefault();
          if (!e.repeat) void send();
        }}
        aria-describedby="tu-count"
      />
      <div id="tu-count" className={`tu-count${chars > limit ? " over" : ""}`}>
        {panel && <span>Enter 전송 · Shift+Enter 줄바꿈</span>}{chars} / {limit}자
      </div>
    </>
  );
  const previewDialog = sessionOk && preview && (
    <DocumentPreview key={preview.doc_id} doc={preview} selected={docs.includes(preview.doc_id)}
      disabled={busy || (!docs.includes(preview.doc_id) && docs.length >= maxDocs)}
      onClose={() => setPreviewId(null)} onToggle={() => toggleDoc(preview.doc_id)} onSessionEnd={loadInfo} />
  );
  const fileChips = (ids: string[], removable: boolean) => (
    <div className="tu-files">
      {ids.map((id) => {
        const doc = info?.documents.find((d) => d.doc_id === id);
        return <div className="tu-file" key={id}>
          <button type="button" className="tu-open" disabled={!doc || !sessionOk} onClick={() => setPreviewId(id)}>
            <GradeMark grade={doc?.grade ?? null} />{doc?.title ?? id}
          </button>
          {removable && <button type="button" aria-label={`${doc?.title ?? id} 첨부 해제`} onClick={() => toggleDoc(id)}>×</button>}
        </div>;
      })}
    </div>
  );
  const attachments = (
    <fieldset className="tu-docs">
      <legend>등록 자료</legend>
      {info && <span className="muted small" aria-live="polite">선택 {docs.length}건 · 최대 {maxDocs}건 · 등록 {info.documents.length}건</span>}
      {(info?.documents ?? []).map((d) => (
        <div key={d.doc_id} className="tu-row">
          <label className="tu-doc">
            <input
              type="checkbox"
              disabled={!docs.includes(d.doc_id) && docs.length >= maxDocs}
              checked={docs.includes(d.doc_id)}
              onChange={() => toggleDoc(d.doc_id)}
            />
            <GradeMark grade={d.grade} />
            <span>{d.title}</span>
            <span className="mono">{d.doc_id}</span>
          </label>
          <button type="button" className="tu-view" aria-label={`${d.title} 보기`} disabled={!sessionOk}
            onClick={() => setPreviewId(d.doc_id)}>보기</button>
        </div>
      ))}
      {info && info.documents.length === 0 && <p className="muted">등록된 자료가 없습니다.</p>}
      <div className="tu-doc-actions">
        {docs.length > 0 && <button type="button" className="tu-view" onClick={() => setDocs([])}>모두 해제</button>}
        {panel && <button type="button" className="btn btn-primary" onClick={() => setDrawer(null)}>선택 완료</button>}
      </div>
    </fieldset>
  );
  const templates = (
    <>
      <label className="tu-label">
        템플릿
        <select value={template} onChange={(e) => pickTemplate(e.target.value)}>
          <option value={AUTO}>첨부 여부에 따라 자동 선택</option>
          {(info?.templates ?? []).map((t) => (
            <option key={t.id} value={t.id}>
              {t.title}
            </option>
          ))}
        </select>
      </label>
      {(chosen?.slots ?? []).map((sl) => (
        <label key={sl.name} className="tu-label">
          {SLOT_LABEL[sl.name] ?? sl.name}
          <select value={slots[sl.name] ?? ""} onChange={(e) => setSlots((cur) => ({ ...cur, [sl.name]: e.target.value }))}>
            {sl.values.map((v) => (
              <option key={v} value={v}>
                {v}
              </option>
            ))}
          </select>
        </label>
      ))}
    </>
  );
  const destination = (
    <>
      <label className="tu-label">
        신고 등급
        <select value={declare} onChange={(e) => setDeclare(e.target.value as Declare)}>
          {(info?.declares ?? (["O", "S", "C", "none"] as Declare[])).map((d) => (
            <option key={d} value={d}>
              {DECLARE_LABEL[d]}
            </option>
          ))}
        </select>
      </label>
      <label className="tu-label">
        요청 목적지
        <select value={model} onChange={(e) => setModel(e.target.value)}>
          {(info?.destinations ?? [{ model: "ext-ai", label: "외부 AI" }]).map((d) => (
            <option key={d.model} value={d.model}>
              {d.model === "ext-ai" ? "외부 AI" : d.model === "int-ai" ? "내부 AI" : d.label}
            </option>
          ))}
        </select>
      </label>
      {model === "ext-ai" && transport === "ohttp" && (
        <label className="tu-label">
          모델
          <select value={externalModel} onChange={(e) => setExternalModel(e.target.value)}
            title={available.length ? "외부 AI 모델" : "이 환경에서는 기본 모델만 사용할 수 있습니다."}>
            <option value={AUTO}>자동</option>
            {["gemma-3-270m-it", "gpt2"].map((id) => (
              <option key={id} value={id} disabled={!available.includes(id)}>
                {id === "gpt2" ? "GPT-2" : "Gemma 3"}{!available.includes(id) && " (미설정)"}
              </option>
            ))}
          </select>
        </label>
      )}
    </>
  );
  const route = info?.experimenter ? (
    <label className="tu-label">
      전송 경로(실험자)
      <select value={transport} onChange={(e) => setTransport(e.target.value)}>
        {info.transports.map((t) => (
          <option key={t.id} value={t.id}>
            {t.label}
          </option>
        ))}
      </select>
    </label>
  ) : null;
  const sendButton = (
    <button type="button" className="btn btn-primary tu-send" aria-label={panel ? "전송" : "보내기"} disabled={!canSend} onClick={() => void send()}>
      {busy ? "…" : panel ? <svg viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M12 20V4m-7 7 7-7 7 7" /></svg> : "보내기"}
    </button>
  );
  const past = (
    <section className="card tu-history" aria-label="지난 질의(이 탭에서만)">
      <h2>지난 질문</h2>
      {!panel && <p className="muted small">새로고침하면 기록이 사라집니다.</p>}
      {history.length === 0 ? <p className="muted">아직 보낸 질문이 없습니다.</p> : null}
      <ol>
        {history.map((h) => (
          <li key={h.id}>
            <button type="button" className="tu-hist" aria-pressed={h.id === shown} onClick={() => setShown(h.id)} disabled={!h.answer}>
              <span className="muted">{new Date(h.at).toLocaleTimeString("ko-KR", { hour12: false })}</span>
              {h.answer ? (
                <span className={`badge tone-${toneOfAction(h.answer.action)}`}>{h.answer.action}</span>
              ) : (
                <span className="badge tone-idle">오류</span>
              )}
              <span className="tu-hist-q">{[...h.question].slice(0, 60).join("")}</span>
              {h.docs.length ? <span className="muted small">자료 {h.docs.join(", ")}</span> : null}
              {h.answer ? <span className="muted small">{Math.round(h.answer.elapsed_ms)}ms</span> : null}
            </button>
          </li>
        ))}
      </ol>
    </section>
  );

  if (panel) {
    return (
      <div className="tu tu-panel" data-logged-in={sessionOk}>
        {previewDialog}
        <header className="tu-head">
          <h1>업무 단말</h1>
          <span className="mono">{info?.terminal}</span>
          {sessionOk && (
            <div className="tu-session" data-testid="session">
              <span>{info?.session.account}{info?.session.experimenter && " (실험자)"}</span>
              <button type="button" className="btn tu-logout" disabled={busy || signingOut} onClick={() => void signOut()}>로그아웃</button>
            </div>
          )}
        </header>
        {sessionOk && presets}
        <div className="tu-feed" ref={feed}>
          {auth}
          {error && <ErrorBanner message={error} />}
          {sessionOk && (
            <>
              {!current && !busy && !error && (
                <div className="tu-help">
                  <svg viewBox="0 0 24 24" width="30" height="30" stroke="currentColor" strokeWidth="1.6" fill="none" strokeLinejoin="round" aria-hidden="true">
                    <path d="M4 3h11a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H7l-5 4V5a2 2 0 0 1 2-2ZM21 9v12l-4-3h-7" />
                  </svg>
                  <strong>어떤 자료가 필요하신가요?</strong>
                  <button type="button" className="tu-view" onClick={() => setDrawer("docs")}>등록 자료 보기</button>
                </div>
              )}
              {busy && <><div className="tu-request">{text}{fileChips(docs, false)}</div><Waiting /></>}
              {!busy && current?.answer && (
                <>
                  <div className="tu-request">
                    {current.question}
                    {current.docs.length > 0 && <><div className="mono">첨부 · {current.docs.join(", ")}</div>{fileChips(current.docs, false)}</>}
                  </div>
                  <ResultCard a={current.answer} />
                  <details><summary>처리 단계</summary><Progress answer={current.answer} busy={false} /></details>
                </>
              )}
              {history.length > 0 && <details><summary>지난 질문 {history.length}건</summary>{past}</details>}
            </>
          )}
        </div>
        <fieldset className="tu-compose" aria-label="질문 보내기" disabled={!sessionOk || busy || signingOut}
          onKeyDown={(event) => { if (event.key === "Escape") setDrawer(null); }}>
          {drawer === "docs" && attachments}
          {drawer === "options" && <div className="tu-options">{templates}{route}</div>}
          {formProblem && <p className="tu-hint">{formProblem}</p>}
          {docs.length > 0 && fileChips(docs, true)}
          {question}
          <div className="tu-target">{destination}</div>
          <div className="tu-actions">
            <button className="btn" type="button" aria-expanded={drawer === "docs"} onClick={() => setDrawer(drawer === "docs" ? null : "docs")}>
              <svg width="15" height="15" stroke="currentColor" strokeWidth="1.8" fill="none" viewBox="0 0 24 24" aria-hidden="true"><path d="m20 11-8 8a6 6 0 0 1-9-9l8-8a4 4 0 0 1 6 6l-8 8a2 2 0 0 1-3-3l8-8"/></svg>
              첨부{docs.length > 0 && ` · ${docs.length}`}
            </button>
            <button className="btn" type="button" aria-expanded={drawer === "options"} onClick={() => setDrawer(drawer === "options" ? null : "options")}>
              {info?.experimenter ? "템플릿 · 경로" : "템플릿"}{template !== AUTO && " ✓"}
            </button>
            {sendButton}
          </div>
        </fieldset>
      </div>
    );
  }

  return (
    <div className="tu tu-standalone" data-logged-in={sessionOk}>
      {previewDialog}
      <header className="tu-head">
        <div className="tu-brand">CUSTODY <span>N2SF</span></div>
        <h1>업무 단말</h1>
        <span className="tu-meta">단말 {info?.terminal ?? "-"}</span>
        {testIssuer ? (
          <span className={`badge tone-${tokenOk ? "ok" : "bad"}`} data-testid="token-state">
            {tokenOk ? `인증 정보 확인${info?.token.expires_at ? ` · 만료 ${new Date(info.token.expires_at * 1000).toLocaleTimeString("ko-KR", { hour12: false })}` : ""}` : "인증 정보 갱신 필요"}
          </span>
        ) : (
          <span className="badge tone-ok" data-testid="token-state">
            Keycloak 로그인
          </span>
        )}
        {sessionOk ? (
          <span className="tu-meta" data-testid="session">
            로그인 <strong>{info?.session.account}</strong>
            {info?.session.experimenter ? " (실험자)" : ""}
            <button type="button" className="btn tu-logout" disabled={busy || signingOut} onClick={() => void signOut()}>
              로그아웃
            </button>
          </span>
        ) : null}
      </header>
      {auth}

      <div className="tu-grid">
        {past}
        <section className="tu-form" aria-label="질문 보내기">
          {presets}
          <div className="tu-thread" ref={feed}>
            {busy && <><div className="tu-request">{text}{fileChips(docs, false)}</div><Waiting /></>}
            {!busy && current?.answer && (
              <>
                <div className="tu-request">{current.question}{fileChips(current.docs, false)}</div>
                <ResultCard a={current.answer} />
              </>
            )}
            {error && <ErrorBanner message={error} />}
            {!busy && !current && !error && <p className="tu-intro">질문을 입력하거나 등록 자료를 선택하세요.</p>}
            <Progress answer={current?.answer ?? null} busy={busy} />
          </div>
          <div className="tu-write">
            {docs.length > 0 && fileChips(docs, true)}
            {question}
            {formProblem && <p className="tu-hint small">{formProblem}</p>}
            {info && !sessionOk && <p className="tu-hint small">로그인하면 질문을 보낼 수 있습니다.</p>}
            <div className="tu-actions">
              <button type="button" className="tu-view" onClick={() => {
                const box = document.querySelector<HTMLInputElement>(".tu-doc input:not(:disabled)");
                box?.focus();
              }} disabled={!info?.documents.length}>자료 선택{docs.length ? ` · ${docs.length}건` : ""}</button>
              {sendButton}
            </div>
          </div>
        </section>
        <aside className="card tu-side" aria-label="전송 옵션">
          <h2>전송 옵션</h2>
          <div className="tu-selects">
            {destination}
            {templates}
            {route}
          </div>
          {attachments}
        </aside>
      </div>
    </div>
  );
}
