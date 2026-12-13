// 관리자 토큰 입력. control 의 모든 API 는 n2sf-admin 역할 토큰을 요구한다(관리망 한정은 망 배치가 맡는다, E07).
// pathmon 이 낸 경로 관제 화면은 경계 VM 내부 읽기 API 를 쓰므로 토큰 없이 볼 수 있다(승인·관측은 control 에서만).
import { useState, type FormEvent, type ReactNode } from "react";
import { looksLikeJwt, setToken, useToken } from "../auth";
import { CLAIMS } from "../claims";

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
      setError("토큰 형식(JWT 세 부분)이 아니다.");
      return;
    }
    setToken(t);
  };
  return (
    <main className="login">
      <div className="card">
        <h2>{app}: 관리자 토큰</h2>
        <p className="notice">
          관리망 control 의 API 는 관리자 역할(n2sf-admin) 토큰만 받는다. 토큰은 이 탭의 sessionStorage 에만 두고, 역할 판단은 매 요청 control 이 다시 한다.
        </p>
        <form onSubmit={submit}>
          <label className="field" htmlFor="token">
            액세스 토큰(Bearer)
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
        <h3>토큰 받기</h3>
        <ul className="small">
          <li>
            로컬 시험 발급자: <code>python -m lab.tools.issuer token --sub admin-001 --role n2sf-admin --ttl 3600</code>
          </li>
          <li>
            Keycloak(--profile iam): realm n2sf 의 관리자 계정(lab-admin)으로 받은 액세스 토큰. 승인은 재개 요청 작성자와 다른 관리자 토큰으로 한다(GOV-POL-01).
          </li>
        </ul>
        <p className="notice">{CLAIMS.noRaw}</p>
      </div>
    </main>
  );
}
