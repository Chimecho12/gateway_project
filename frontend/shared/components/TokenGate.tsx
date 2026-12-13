// 관리자 토큰 입력. control 의 모든 API 는 n2sf-admin 역할 토큰을 요구한다(관리망 한정은 망 배치가 맡는다, E07).
// pathmon 이 낸 경로 관제 화면은 경계 VM 내부 읽기 API 를 쓰므로 토큰 없이 볼 수 있다(승인·관측은 control 에서만).
import { useState, type FormEvent, type ReactNode } from "react";
import { looksLikeJwt, setToken, useToken } from "../auth";

export function TokenGate({ app, allowAnonymous = false, children }: { app: string; allowAnonymous?: boolean; children: ReactNode }) {
  const token = useToken();
  const [anonymous, setAnonymous] = useState(false);
  const [draft, setDraft] = useState("");
  const [error, setError] = useState<string | null>(null);
  if (token || anonymous) return <>{children}</>;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const t = draft.trim().replace(/^Bearer\s+/i, "");
    if (!looksLikeJwt(t)) {
      setError("토큰 형식을 확인해 주세요. JWT는 마침표로 구분된 세 부분으로 구성됩니다.");
      return;
    }
    setToken(t);
  };
  return (
    <main className="login">
      <div className="card">
        <h2>{app} 로그인</h2>
        <form onSubmit={submit}>
          <label className="field" htmlFor="token">
            관리자 액세스 토큰
          </label>
          <textarea id="token" value={draft} onChange={(e) => setDraft(e.target.value)} autoComplete="off" spellCheck={false} />
          {error ? <p role="alert" className="small" style={{ color: "var(--c-bad)" }}>{error}</p> : null}
          <div className="row" style={{ marginTop: 8 }}>
            <button className="btn btn-primary" type="submit">
              들어가기
            </button>
            {allowAnonymous ? (
              <button className="btn" type="button" onClick={() => setAnonymous(true)}>
                토큰 없이 보기(경로 관제 서버에서 연 경우)
              </button>
            ) : null}
          </div>
        </form>
        <details><summary>관리자 토큰 발급 방법</summary>
        <ul className="small">
          <li>
            로컬 시험 발급자: <code>python -m lab.tools.issuer token --sub admin-001 --role n2sf-admin --ttl 3600</code>
          </li>
          <li>
            Keycloak에서는 n2sf 영역의 관리자 계정으로 토큰을 발급받으세요. 재개 요청은 다른 관리자가 승인해야 합니다.
          </li>
        </ul></details>
      </div>
    </main>
  );
}
