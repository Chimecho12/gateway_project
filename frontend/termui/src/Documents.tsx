import { useEffect, useRef, useState } from "react";
import { GradeMark } from "../../shared/components/GradeMark";
import { previewDocument, type RegisteredDocument, TermError } from "./api";

interface PreviewProps {
  doc: RegisteredDocument;
  selected: boolean;
  disabled: boolean;
  onToggle: () => void;
  onClose: () => void;
  onSessionEnd: () => void;
}

/** The dialog owns the only copy of the body. It is never used as a question or in history. */
export function DocumentPreview({ doc, selected, disabled, onToggle, onClose, onSessionEnd }: PreviewProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    const ctl = new AbortController();
    const modal = dialog.current!;
    if (typeof modal.showModal === "function") modal.showModal();
    else modal.open = true;
    previewDocument(doc.doc_id, ctl.signal).then((res) => {
      if (!ctl.signal.aborted && res.doc_id === doc.doc_id) setText(res.text);
    }).catch((err: unknown) => {
      if (ctl.signal.aborted) return;
      if (err instanceof TermError && err.loginProblem) onSessionEnd();
      setError(err instanceof TermError ? err.message : "자료를 열지 못했습니다.");
    });
    return () => {
      ctl.abort();
      modal.close?.();
    };
  }, [doc.doc_id, onSessionEnd]);
  return (
    <dialog className="tu-preview" ref={dialog} aria-labelledby="preview-title"
      onCancel={(e) => { e.preventDefault(); onClose(); }}
      onKeyDown={(e) => { if (e.key === "Escape") { e.preventDefault(); onClose(); } }}>
      <header>
        <GradeMark grade={doc.grade} />
        <div><h2 id="preview-title">{doc.title}</h2><span className="muted small">{doc.doc_id}</span></div>
        <button type="button" className="btn" onClick={onClose}>닫기</button>
      </header>
      {error ? <p role="alert">{error}</p> : text === null ? <p role="status">자료를 열고 있습니다…</p>
        : <pre tabIndex={0}>{text || "내용이 비어 있습니다."}</pre>}
      <footer>
        <span className="muted small">{text !== null && `${[...text].length.toLocaleString("ko-KR")}자`}</span>
        <button type="button" className="btn btn-primary" disabled={disabled || text === null}
          onClick={() => { onToggle(); onClose(); }}>{selected ? "첨부 해제" : "질문에 첨부"}</button>
      </footer>
    </dialog>
  );
}

export function Waiting() {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const start = Date.now();
    const timer = window.setInterval(() => setSeconds(Math.floor((Date.now() - start) / 1000)), 1000);
    return () => window.clearInterval(timer);
  }, []);
  return <div className="tu-wait" role="status">
    <span className="tu-dots" aria-hidden="true"><i /><i /><i /></span>
    <span>응답을 기다리는 중</span>
    <span aria-hidden="true">{seconds > 0 && `${seconds}초`}</span>
  </div>;
}
