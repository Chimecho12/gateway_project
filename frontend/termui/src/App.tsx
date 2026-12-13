// 업무 단말 화면(시연). 사람이 그 자리에서 입력한 질문을 termui 서버로 보내고, 서버가 기존 Terminal 클라이언트로
// 게이트웨이(내용 판정은 dlp-svc)를 거쳐 받은 판정·코드·설명·모델 응답·걸린 시간을 보인다. 미리 만든 결과가 아니다.
// 모델 응답은 React 텍스트로만 그린다(HTML 해석 없음). 지난 질의는 이 탭의 메모리에만 있고 새로 고치면 사라진다.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ErrorBanner, ExperimentBanner } from "../../shared/components/Banner";
import { CodeBadge } from "../../shared/components/CodeBadge";
import { GradeMark } from "../../shared/components/GradeMark";
import { toneOfAction } from "../../shared/codes";
import { modelLabel } from "../../shared/models";
import { type Answer, type Declare, type Question, type StageResult, type TermInfo, TermError, ask, getInfo } from "./api";
import { EXAMPLES, type Example } from "./examples";

export const TOKEN_MESSAGE = "토큰 없음·만료, PC 에서 다시 넣으세요";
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
        <p className="tu-noanswer">{a.action === "PASS" ? "응답 본문 없음" : "외부로 보내지 않았거나 응답을 들이지 않았다(모델 응답 없음)."}</p>
      )}
      <p className="muted small">
        요청 참조값 {a.request_ref ?? "-"} · 처리 증거 대조 {a.evidence_check ?? "-"} · 실시간 관제 화면에서 같은 요청을 볼 수 있다(원문 없이 단계·코드만)
      </p>
    </section>
  );
}

export function App() {
  const [info, setInfo] = useState<TermInfo | null>(null);
  const [infoError, setInfoError] = useState<string | null>(null);
  const [text, setText] = useState("");
  const [docs, setDocs] = useState<string[]>([]);
  const [declare, setDeclare] = useState<Declare>("O");
  const [model, setModel] = useState("ext-ai");
  const [transport, setTransport] = useState("ohttp");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [shown, setShown] = useState<number | null>(null);
  const nextId = useRef(1);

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

  const limit = info?.limits.text_chars ?? 2000;
  const chars = useMemo(() => [...text].length, [text]);
  const tokenOk = info?.token.state === "ok";
  const current = history.find((h) => h.id === shown) ?? null;
  const canSend = !busy && tokenOk && text.trim().length > 0 && chars <= limit;

  const fill = (ex: Example) => {
    setText(ex.text);
    setDocs(ex.docs.filter((d) => info?.documents.some((x) => x.doc_id === d) ?? true));
    setDeclare(ex.declare);
    setError(null);
  };

  const toggleDoc = (id: string) => setDocs((d) => (d.includes(id) ? d.filter((x) => x !== id) : [...d, id].slice(0, info?.limits.docs ?? 3)));

  const send = async () => {
    if (!canSend) return;
    const q: Question = { text, docs, declare, model, transport };
    const id = nextId.current++;
    setBusy(true);
    setError(null);
    setShown(null);
    try {
      const a = await ask(q);
      setHistory((h) => [{ id, at: Date.now(), question: text, docs, answer: a, error: null }, ...h].slice(0, 50));
      setShown(id);
    } catch (e) {
      const msg = e instanceof TermError ? (e.tokenProblem ? TOKEN_MESSAGE : `${e.message} (${e.code})`) : "알 수 없는 오류";
      setError(msg);
      setHistory((h) => [{ id, at: Date.now(), question: text, docs, answer: null, error: msg }, ...h].slice(0, 50));
      if (e instanceof TermError && e.tokenProblem) loadInfo();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="tu">
      <header className="tu-head">
        <h1>업무 단말</h1>
        <span className="tu-meta">단말 {info?.terminal ?? "-"}</span>
        <span className={`badge tone-${tokenOk ? "ok" : "bad"}`} data-testid="token-state">
          {tokenOk ? `토큰 있음${info?.token.expires_at ? ` · 만료 ${new Date(info.token.expires_at * 1000).toLocaleTimeString("ko-KR", { hour12: false })}` : ""}` : "토큰 없음·만료"}
        </span>
        <span className="tu-meta muted">질문은 게이트웨이 검사를 거쳐서만 나간다</span>
      </header>
      {infoError ? <ErrorBanner message={infoError} /> : null}
      {info && !tokenOk ? (
        <div className="banner banner-error tu-token" role="alert" data-testid="token-banner">
          <strong>{TOKEN_MESSAGE}</strong>
          <span>토큰 파일을 바꿔 넣으면 다시 띄우지 않아도 다음 질문부터 쓴다.</span>
        </div>
      ) : null}

      <div className="tu-grid">
        <section className="card tu-form" aria-label="질문 보내기">
          <div className="tu-examples" role="group" aria-label="발표용 예시(입력창만 채움)">
            {EXAMPLES.map((ex) => (
              <button key={ex.id} type="button" className="btn" onClick={() => fill(ex)} data-example={ex.id}>
                <span>{ex.label}</span>
                <span className="tu-observed">로컬 확인: {ex.observed}</span>
              </button>
            ))}
          </div>
          <label className="tu-label" htmlFor="tu-text">
            질문
          </label>
          <textarea
            id="tu-text"
            value={text}
            onChange={(e) => setText(e.target.value)}
            maxLength={limit * 2}
            placeholder="질문을 입력한다. 예시 버튼은 입력창만 채운다."
            aria-describedby="tu-count"
          />
          <div id="tu-count" className={`tu-count${chars > limit ? " over" : ""}`}>
            {chars} / {limit}자
          </div>

          <fieldset className="tu-docs">
            <legend>시연용 자료 첨부(표지 등급)</legend>
            {(info?.documents ?? []).map((d) => (
              <label key={d.doc_id} className="tu-doc">
                <input type="checkbox" checked={docs.includes(d.doc_id)} onChange={() => toggleDoc(d.doc_id)} />
                <GradeMark grade={d.grade} />
                <span className="mono">{d.doc_id}</span>
                <span>{d.title}</span>
              </label>
            ))}
            {info && info.documents.length === 0 ? <p className="muted">단말에 자료가 없다</p> : null}
          </fieldset>

          <div className="tu-selects">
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
            {info?.experimenter ? (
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
            ) : null}
          </div>
          <button type="button" className="btn btn-primary tu-send" disabled={!canSend} onClick={() => void send()}>
            {busy ? "보내는 중…" : "보내기"}
          </button>
          {error ? <ErrorBanner message={error} /> : null}
        </section>

        <div className="tu-side">
          <Progress answer={current?.answer ?? null} busy={busy} />
          {current?.answer ? <ResultCard a={current.answer} /> : null}
        </div>
      </div>

      <section className="card tu-history" aria-label="지난 질의(이 탭에서만)">
        <h2>지난 질의(이 탭에서만, 새로 고치면 사라진다)</h2>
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
    </div>
  );
}
