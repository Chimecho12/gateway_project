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
import { EXAMPLES, type Example } from "./examples";

export const TOKEN_MESSAGE = "토큰 없음·만료, PC 에서 다시 넣으세요";
export const LOGIN_MESSAGE = "로그인하지 않았거나 로그인이 만료됐다. 계정으로 다시 로그인한다";
const AUTO = "auto";
const SLOT_LABEL: Record<string, string> = { length: "분량", lang: "언어", dept_code: "부서 코드", year: "연도" };
const BASIS_LABEL: Record<string, string> = { inherit_request: "요청 등급 상속(하향 금지)" };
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
          ? "처리 중… 게이트웨이가 검사하고 결과를 돌려줄 때까지 기다린다(단계별 진행은 결과가 오면 표시)."
          : stopAt
            ? `판정 위치: ${stopAt.name}에서 ${STEP_LABEL[stopAt.result] ?? stopAt.result}`
            : answer
              ? "모든 단계를 지나 응답이 반입 검증을 통과했다."
              : ""}
      </p>
    </div>
  );
}

const SDPN_LABEL: Record<string, string> = {
  ALLOW_EXT: "허용(외부 AI)",
  ALLOW_INT: "허용(내부 AI)",
  RESTRICT_INT: "Restrict(내부 AI 로 전환)",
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
          {a.action} {ACTION_LABEL[a.action] ?? a.action_ko}
        </span>
        <span className="tu-meta">
          걸린 시간 <strong>{Math.round(a.elapsed_ms).toLocaleString("ko-KR")}ms</strong>
          {a.gateway_ms !== null ? ` (게이트웨이 ${Math.round(a.gateway_ms).toLocaleString("ko-KR")}ms)` : ""}
        </span>
        <span className={`badge tone-${a.ohttp ? "ok" : "warn"}`}>{a.ohttp ? "OHTTP 전송" : `OHTTP 아님(${a.transport ?? "-"})`}</span>
        {a.grade ? (
          <span className="tu-meta">
            묶음 등급 <GradeMark grade={a.grade} />
          </span>
        ) : null}
      </div>
      {a.experimental ? <ExperimentBanner reasons={["이 질문은 실험 정책(경로 비교 실험)으로 나갔다"]} /> : null}
      {a.sdpn ? <SdpnLine s={a.sdpn} routed={a.routed_dest ?? null} /> : null}
      {a.explain.length ? (
        <ul className="tu-codes" aria-label="판정 코드와 설명">
          {a.explain.map((e) => (
            <li key={e.code}>
              <CodeBadge code={e.code} />
              <span>{e.meaning}</span>
              <span className="muted small">
                {e.stage} 단계 · 통제 {e.control_id}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">판정 코드 없음</p>
      )}
      {a.notices.length ? (
        <ul className="tu-notices" aria-label="안내">
          {a.notices.map((n) => (
            <li key={n}>{n}</li>
          ))}
        </ul>
      ) : null}
      {a.action === "PASS" && a.answer !== null ? (
        <div className="tu-answer-wrap">
          <h3 data-testid="answer-model">
            모델 응답{a.model_id ? ` · ${modelLabel(a.model_id)}` : ""}
            {a.model_id && !modelLabel(a.model_id).includes(a.model_id) ? <span className="muted small mono"> ({a.model_id})</span> : null}
          </h3>
          <pre className="tu-answer" data-testid="answer">
            {a.answer}
          </pre>
        </div>
      ) : (
        <p className="tu-noanswer">{a.action === "PASS" ? "응답 본문 없음" : "모델 응답 없음"}</p>
      )}
      {a.action === "PASS" && a.label ? (
        <p className="tu-label-line" data-testid="response-label">
          반입 라벨 <GradeMark grade={a.label.grade} /> {BASIS_LABEL[a.label.basis] ?? a.label.basis}
          <span className="muted small">
            {" "}
            · 세션 하한 {a.label.floor_after ?? "-"} · 턴 {a.label.turn_ref ?? "-"}
          </span>
        </p>
      ) : null}
      <p className="muted small">
        요청 참조값 {a.request_ref ?? "-"}
        {a.template ? ` · 템플릿 ${a.template}` : ""} · 처리 증거 대조 {a.evidence_check ?? "-"}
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
    if (busy || !password) return;
    const pw = password;
    setPassword("");
    setBusy(true);
    setError(null);
    try {
      await login(account, pw);
      onDone();
    } catch (err) {
      setError(err instanceof TermError ? (err.tokenProblem ? TOKEN_MESSAGE : `${err.message} (${err.code})`) : "알 수 없는 오류");
    } finally {
      setBusy(false);
    }
  };
  return (
    <form className="card tu-login" aria-label="로그인" onSubmit={(e) => void submit(e)} data-testid="login">
      <h2>로그인</h2>
      <label className="tu-label">
        계정
        <select value={account} onChange={(e) => setAccount(e.target.value)} autoComplete="username">
          {info.login.accounts.map((a) => (
            <option key={a} value={a}>
              {a}
            </option>
          ))}
        </select>
      </label>
      <label className="tu-label">
        비밀번호
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" maxLength={256} />
      </label>
      <button type="submit" className="btn btn-primary" disabled={busy || !password}>
        {busy ? "로그인 중…" : "로그인"}
      </button>
      {error ? <ErrorBanner message={error} /> : null}
    </form>
  );
}

function templateProblem(t: TemplateInfo | undefined, docs: string[]): string | null {
  if (!t) return null;
  if (t.docs === "required" && docs.length === 0) return "이 템플릿은 자료를 하나 이상 고른다";
  if (t.docs === "none" && docs.length > 0) return "이 템플릿은 자료를 붙이지 않는다";
  return null;
}

export function App() {
  const panel = new URLSearchParams(window.location.search).get("panel") === "1";
  const [info, setInfo] = useState<TermInfo | null>(null);
  const [infoError, setInfoError] = useState<string | null>(null);

  const loadInfo = useCallback((signal?: AbortSignal) => {
    getInfo(signal)
      .then((i) => {
        setInfo(i);
        setInfoError(null);
      })
      .catch((e: unknown) => {
        if (e instanceof DOMException && e.name === "AbortError") return;
        setInfoError(e instanceof TermError ? e.message : "업무 단말 화면 서버에 닿지 않는다");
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
  const key = panel ? JSON.stringify([info?.session.state, info?.session.account]) : "full";
  return <Terminal key={key} panel={panel} info={info} infoError={infoError} loadInfo={loadInfo} />;
}

interface TerminalProps {
  panel: boolean;
  info: TermInfo | null;
  infoError: string | null;
  loadInfo: () => void;
}

function Terminal({ panel, info, infoError, loadInfo }: TerminalProps) {
  const [drawer, setDrawer] = useState<"docs" | "options" | null>(null);
  const feed = useRef<HTMLDivElement>(null);
  const [text, setText] = useState("");
  const [docs, setDocs] = useState<string[]>([]);
  const [declare, setDeclare] = useState<Declare>("O");
  const [model, setModel] = useState("ext-ai");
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
  const formProblem = info && docs.length > maxDocs
    ? `첨부는 최대 ${maxDocs}건입니다. 선택한 자료를 줄여 주세요.`
    : templateProblem(chosen, docs);
  const current = history.find((h) => h.id === shown) ?? null;
  const canSend = !busy && sessionOk && text.trim().length > 0 && chars <= limit && formProblem === null;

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
    try {
      await logout();
    } catch {
      // 세션은 서버에서 만료로도 닫힌다. 화면 상태만 새로 읽는다
    }
    loadInfo();
  };

  const toggleDoc = (id: string) => setDocs((selected) => {
    if (selected.includes(id)) return selected.filter((x) => x !== id);
    return selected.length < maxDocs ? [...selected, id] : selected;
  });

  const send = async () => {
    if (!canSend) return;
    const q: Question = template === AUTO ? { text, docs, declare, model, transport } : { text, docs, declare, model, transport, template, slots };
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
          <span>토큰 파일을 바꿔 넣은 뒤 다시 로그인한다.</span>
        </div>
      ) : null}
      {info && !sessionOk ? <LoginCard info={info} onDone={loadInfo} /> : null}
    </>
  );
  const presets = (
    <div className="tu-examples" role="group" aria-label="발표용 예시(입력창만 채움)">
      {EXAMPLES.map((ex) => (
        <button key={ex.id} type="button" className="btn" onClick={() => fill(ex)} data-example={ex.id}>
          <span>{ex.label}</span>
          {!panel && <span className="tu-observed">로컬 확인: {ex.observed}</span>}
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
        placeholder={panel ? (sessionOk ? "질문을 입력하세요" : "로그인 후 질문을 입력하세요") : "질문을 입력한다. 예시 버튼은 입력창만 채운다."}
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
  const attachments = (
    <fieldset className="tu-docs">
      <legend>{panel ? "등록 자료 첨부" : "시연용 자료 첨부(표지 등급)"}</legend>
      {info && <span className="muted small" aria-live="polite">선택 {docs.length}건 · 최대 {maxDocs}건 · 등록 {info.documents.length}건</span>}
      {(info?.documents ?? []).map((d) => (
        <label key={d.doc_id} className="tu-doc">
          <input
            type="checkbox"
            disabled={!docs.includes(d.doc_id) && docs.length >= maxDocs}
            checked={docs.includes(d.doc_id)}
            onChange={() => toggleDoc(d.doc_id)}
          />
          <GradeMark grade={d.grade} />
          <span className="mono">{d.doc_id}</span>
          <span>{d.title}</span>
        </label>
      ))}
      {info && info.documents.length === 0 ? <p className="muted">단말에 자료가 없다</p> : null}
    </fieldset>
  );
  const templates = (
    <>
      <label className="tu-label">
        템플릿
        <select value={template} onChange={(e) => pickTemplate(e.target.value)}>
          <option value={AUTO}>자동(자료가 있으면 자료 근거 질의응답, 없으면 자유 질문)</option>
          {(info?.templates ?? []).map((t) => (
            <option key={t.id} value={t.id}>
              {t.title} ({t.id})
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
        등급 선언
        <select value={declare} onChange={(e) => setDeclare(e.target.value as Declare)}>
          {(info?.declares ?? (["O", "S", "C", "none"] as Declare[])).map((d) => (
            <option key={d} value={d}>
              {DECLARE_LABEL[d]}
            </option>
          ))}
        </select>
      </label>
      <label className="tu-label">
        목적지
        <select value={model} onChange={(e) => setModel(e.target.value)}>
          {(info?.destinations ?? [{ model: "ext-ai", label: "외부 AI(ext-ai)" }]).map((d) => (
            <option key={d.model} value={d.model}>
              {d.label}
            </option>
          ))}
        </select>
      </label>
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
    <button type="button" className="btn btn-primary tu-send" disabled={!canSend} onClick={() => void send()}>
      {busy ? "보내는 중…" : panel ? "전송" : "보내기"}
    </button>
  );
  const past = (
    <section className="card tu-history" aria-label="지난 질의(이 탭에서만)">
      <h2>{panel ? "지난 질의" : "지난 질의(이 탭에서만, 새로 고치면 사라진다)"}</h2>
      {history.length === 0 ? <p className="muted">아직 없음</p> : null}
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
      <div className="tu tu-panel">
        <header className="tu-head">
          <h1>업무 단말 입력</h1>
          <span className="mono">{info?.terminal}</span>
          {sessionOk && (
            <div className="tu-session" data-testid="session">
              <span>{info?.session.account}{info?.session.experimenter && " (실험자)"}</span>
              <button type="button" className="btn tu-logout" disabled={busy} onClick={() => void signOut()}>로그아웃</button>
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
                <p className="tu-help">예시를 선택하거나 직접 질문을 입력하세요. 첨부에서 업무 단말에 등록된 자료를 선택할 수 있습니다.</p>
              )}
              {busy && <p role="status">게이트웨이에서 요청을 처리하고 있습니다.</p>}
              {current?.answer && (
                <>
                  <div className="tu-request">
                    {current.question}
                    {current.docs.length > 0 && <div className="mono">첨부 · {current.docs.join(", ")}</div>}
                  </div>
                  <ResultCard a={current.answer} />
                  <details><summary>처리 단계</summary><Progress answer={current.answer} busy={false} /></details>
                </>
              )}
              {history.length > 0 && past}
            </>
          )}
        </div>
        <fieldset className="tu-compose" aria-label="질문 보내기" disabled={!sessionOk}>
          {drawer === "docs" && attachments}
          {drawer === "options" && <div className="tu-options">{templates}{route}</div>}
          {formProblem && <p className="tu-hint">{formProblem}</p>}
          <div className="tu-target">{destination}</div>
          {question}
          <div className="tu-actions">
            <button className="btn" type="button" aria-expanded={drawer === "docs"} onClick={() => setDrawer(drawer === "docs" ? null : "docs")}>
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
    <div className="tu">
      <header className="tu-head">
        <h1>업무 단말</h1>
        <span className="tu-meta">단말 {info?.terminal ?? "-"}</span>
        {testIssuer ? (
          <span className={`badge tone-${tokenOk ? "ok" : "bad"}`} data-testid="token-state">
            {tokenOk ? `토큰 있음${info?.token.expires_at ? ` · 만료 ${new Date(info.token.expires_at * 1000).toLocaleTimeString("ko-KR", { hour12: false })}` : ""}` : "토큰 없음·만료"}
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
            <button type="button" className="btn tu-logout" onClick={() => void signOut()}>
              로그아웃
            </button>
          </span>
        ) : null}
      </header>
      {auth}

      <div className="tu-grid">
        <section className="card tu-form" aria-label="질문 보내기">
          {presets}
          {question}
          {attachments}
          <div className="tu-selects">
            {templates}
            {destination}
            {route}
          </div>
          {formProblem ? <p className="tu-hint muted small">{formProblem}</p> : null}
          {info && !sessionOk ? <p className="tu-hint muted small">로그인한 뒤 보낼 수 있다</p> : null}
          {sendButton}
          {error ? <ErrorBanner message={error} /> : null}
        </section>

        <div className="tu-side">
          <Progress answer={current?.answer ?? null} busy={busy} />
          {current?.answer ? <ResultCard a={current.answer} /> : null}
        </div>
      </div>
      {past}
    </div>
  );
}
