"""관리·관제 화면의 서버 쪽 시험(IF-UI-02·03·04, NFR-MAI-02, NFR-POL-06).

UI01 화면용 판정 코드 생성물 = 판정 코드 사전, 스키마 통과
UI02 정적 파일 제공: 목록 밖 경로(.., 인코딩, 역슬래시, 절대 경로, NUL, 숨김 파일)는 404, 폴더 밖 파일을 읽지 못함
UI03 pathmon 은 관리 대시보드 파일을 내지 않음, 응답에 CSP·nosniff
UI04 control GET /v1/experiments: 관리자만, 배너, 원문 없음
UI05 pathmon /v1/pathmon/* 별칭이 읽기 API 와 같은 응답
UI06 화면 소스에 HTML 삽입(dangerouslySetInnerHTML·innerHTML·eval) 없음
UI07 새 문서·화면 문구에 근거를 넘는 표현 없음(NFR-POL-06)
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.common import schema
from backend.common.codes import dictionary
from backend.common.webui import SECURITY_HEADERS, StaticUI, build_index

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "frontend"


def test_ui01_ui_code_dictionary_matches_backend_and_schema():
    generated = json.loads((FRONTEND / "shared" / "generated" / "verdict_codes.json").read_text(encoding="utf-8"))
    assert generated == dictionary()
    schema.check("verdict_codes", generated)
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "gen_ui_codes.py"), "--check"], capture_output=True, check=False)
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")


def _dist(tmp_path: Path) -> Path:
    root = tmp_path / "dist"
    (root / "assets").mkdir(parents=True)
    for app in ("admin", "pathctl"):
        (root / app).mkdir()
        (root / app / "index.html").write_text(
            f'<script type="module" src="../assets/{app}-1.js"></script><link rel="stylesheet" href="../assets/{app}-1.css">', encoding="utf-8")
        (root / "assets" / f"{app}-1.js").write_text('import "./shared-1.js";', encoding="utf-8")
        (root / "assets" / f"{app}-1.css").write_text("body{}", encoding="utf-8")
    (root / "assets" / "shared-1.js").write_text("export const x = 1;", encoding="utf-8")
    (root / "assets" / "orphan.js").write_text("export const y = 2;", encoding="utf-8")
    (root / "assets" / ".hidden.js").write_text("hidden-file", encoding="utf-8")
    (tmp_path / "outside.txt").write_text("OUTSIDE-FILE", encoding="utf-8")
    return root


def _client(root: Path, apps: tuple[str, ...]) -> TestClient:
    app = FastAPI()
    ui = StaticUI(root, apps)

    @app.get("/ui/{rel:path}")
    async def files(rel: str):
        return ui.response(rel)

    return TestClient(app, follow_redirects=False)


def test_ui02_static_ui_serves_only_listed_files(tmp_path):
    root = _dist(tmp_path)
    c = _client(root, ("admin", "pathctl"))
    ok = c.get("/ui/admin/")
    assert ok.status_code == 200 and ok.headers["content-type"].startswith("text/html")
    assert c.get("/ui/assets/shared-1.js").status_code == 200
    assert c.get("/ui/pathctl").status_code == 307
    assert c.get("/ui/").headers["location"] == "/ui/admin/"
    attempts = [
        "/ui/../outside.txt", "/ui/%2e%2e/outside.txt", "/ui/assets/%2e%2e/%2e%2e/outside.txt", "/ui/assets/..%2f..%2foutside.txt",
        "/ui/assets/..%5c..%5coutside.txt", "/ui/%2F%2Fetc/passwd", "/ui/C:%5CWindows%5Cwin.ini", "/ui/assets/shared-1.js%00.html",
        "/ui/assets/orphan.js", "/ui/assets/.hidden.js", "/ui/admin/index.html/..", "/ui/assets", "/ui/admin/../../outside.txt",
        "/ui/%5C%5Cserver%5Cshare%5Cx", "/ui/admin/index.htm",
    ]
    for path in attempts:
        r = c.get(path)
        assert r.status_code in (404, 307), (path, r.status_code)
        assert b"OUTSIDE-FILE" not in r.content and b"hidden-file" not in r.content and b"y = 2" not in r.content, path
    index = build_index(root, ("admin", "pathctl"))
    assert set(index) == {"admin/index.html", "pathctl/index.html", "assets/admin-1.js", "assets/admin-1.css", "assets/pathctl-1.js",
                          "assets/pathctl-1.css", "assets/shared-1.js"}
    assert all(root.resolve() in e.path.parents for e in index.values())


def test_ui03_pathmon_does_not_serve_admin_and_sets_security_headers(tmp_path):
    root = _dist(tmp_path)
    c = _client(root, ("pathctl",))
    assert c.get("/ui/admin/").status_code == 404
    assert c.get("/ui/assets/admin-1.js").status_code == 404
    r = c.get("/ui/pathctl/")
    assert r.status_code == 200
    for k, v in SECURITY_HEADERS.items():
        assert r.headers[k] == v
    assert "script-src 'self'" in r.headers["content-security-policy"] and "unsafe-eval" not in r.headers["content-security-policy"]
    missing = _client(tmp_path / "nothing", ("pathctl",)).get("/ui/pathctl/")
    assert missing.status_code == 404 and missing.json() == {"error": "ui_not_built"}


@pytest.fixture()
def control(monkeypatch, tmp_path):
    from backend.common.oidc import OidcConfig, TokenVerifier
    from lab.services import control_app
    from lab.tools import issuer as test_issuer

    jwk, jwks = test_issuer.generate()
    verifier = TokenVerifier(OidcConfig(issuer=test_issuer.ISSUER, audience=test_issuer.AUDIENCE, algorithms=(test_issuer.ALGORITHM,),
                                        jwks=jwks, allowed_roles=("n2sf-user", "n2sf-admin")))
    monkeypatch.setattr(control_app, "_parts", {"verifier": verifier, "actor_key": b"k" * 32})
    exp = tmp_path / "observation"
    exp.mkdir()
    monkeypatch.setenv("N2SF_EXPERIMENTS_DIR", str(exp))
    user = {"authorization": "Bearer " + test_issuer.mint(jwk, "user-001", ["n2sf-user"])}
    admin = {"authorization": "Bearer " + test_issuer.mint(jwk, "admin-001", ["n2sf-admin"])}
    return TestClient(control_app.app), exp, user, admin


def test_ui04_experiments_endpoint_is_admin_only_with_banner(control):
    client, exp, user, admin = control
    (exp / "fr_tst_05.json").write_text(json.dumps({"configs": {"H": {"accuracy": 1.0}}}), encoding="utf-8")
    (exp / "o01.json").write_text("{broken", encoding="utf-8")
    (exp / "unknown.json").write_text(json.dumps({"x": 1}), encoding="utf-8")
    assert client.get("/v1/experiments").status_code == 401
    assert client.get("/v1/experiments", headers=user).status_code == 403
    r = client.get("/v1/experiments", headers=admin)
    assert r.status_code == 200
    body = r.json()
    assert body["banner"] == "실제 운영에서는 볼 수 없음" and body["resource"] == "test-experiments"
    assert set(body["results"]) == {"fr_tst_05"}


def test_ui04b_committed_experiment_results_have_no_raw_fields():
    from testkit.observation.report import forbidden_keys

    for path in sorted((ROOT / "docs" / "observation").glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        assert forbidden_keys(data) == [], path.name
        assert "generated_at" in data, path.name


@pytest.fixture()
def pathmon_mon(tmp_path):
    from backend.common.signing import KeyRing
    from backend.common.telemetry import TelemetryEmitter
    from backend.pathmon.monitor import Pathmon
    from testkit.fixtures import TEST_KEY_CONFIG_SHA256, build_world

    w = build_world(status_path=tmp_path / "policy_status.json", telemetry=TelemetryEmitter(None, "core"))
    ring = KeyRing([w.resume_key.verify_key()])
    return Pathmon(w.policy.current, ring, tmp_path / "policy_status.json", {"key_id": 1, "key_config_sha256": TEST_KEY_CONFIG_SHA256})


def test_ui05_pathmon_aliases_match_read_api(monkeypatch, pathmon_mon):
    from lab.services import pathmon_app

    monkeypatch.setattr(pathmon_app, "_parts", {"mon": pathmon_mon})
    c = TestClient(pathmon_app.app)
    for view in ("flow", "ohttp", "rules", "actions", "alerts", "requests"):
        a, b = c.get(f"/v1/{view}"), c.get(f"/v1/pathmon/{view}")
        assert a.status_code == b.status_code == 200, view
        assert a.json() == b.json(), view
    assert c.get("/v1/pathmon/nope").status_code == 404
    assert c.get("/v1/pathmon/requests/" + "f" * 64).status_code == 404


def _sources() -> list[Path]:
    out: list[Path] = []
    for sub in ("shared", "admin", "pathctl", "termui"):
        out += [p for p in (FRONTEND / sub).rglob("*") if p.suffix in (".ts", ".tsx", ".html") and "generated" not in p.parts]
    return out


def test_ui06_frontend_sources_never_interpret_html():
    pattern = re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function\(")
    sources = _sources()
    assert len(sources) > 20
    hits = [str(p.relative_to(ROOT)) for p in sources if pattern.search(p.read_text(encoding="utf-8"))]
    assert hits == []


BANNED_FILE = FRONTEND / "shared" / "claims_banned.json"


def overclaims(text: str) -> list[str]:
    data = json.loads(BANNED_FILE.read_text(encoding="utf-8"))
    unqualified = [s for s in re.split(r"\r?\n|[.!?](?=\s|$)", text) if not re.search(data["condition"], s)]
    return ([w for w in data["phrases"] if w in text] + [p for p in data["patterns"] if re.search(p, text)]
            + [p for p in data["conditional_patterns"] if any(re.search(p, s) for s in unqualified)])


def _claim_targets() -> list[Path]:
    """문서·화면 전체(R2-M6): 모든 docs/**/*.md, 저장소의 모든 README.md, 화면 소스. claims.ts 와 목록 파일만 뺀다."""
    skip = {"node_modules", "dist", ".venv", "state", "secure", ".run", ".git", ".tmp"}
    targets = [p for p in _sources() if p.name != "claims.ts"]
    targets += [p for p in sorted((ROOT / "docs").rglob("*.md")) if not skip & set(p.parts)]
    targets += [p for p in sorted(ROOT.rglob("README.md")) if not skip & set(p.relative_to(ROOT).parts)]
    return sorted(set(targets))


def test_ui07_docs_and_screens_avoid_overclaims():
    targets = _claim_targets()
    assert len(targets) > 40
    found = []
    for p in targets:
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            found += [f"{p.relative_to(ROOT)}:{i}: {w}" for w in overclaims(line)]
    assert found == []


def test_ui07b_banned_patterns_catch_variants():
    for text in ("요청을 막아 준다", "유출을 막았다", "기밀성을 보장한다", "보장된다", "완벽하게 숨긴다", "전부 탐지", "모두 차단한다", "완전히 숨긴다"):
        assert overclaims(text), text
    for text in ("보장하지 않는다", "보장이 아니다", "B-PTH 로 닫는다", "기준 충족"):
        assert overclaims(text) == [], text


@pytest.mark.parametrize("claim", ["연결을 끊는다", "연결을 끊어 준다", "익명성 유지"])
def test_ui07c_qualification_must_be_in_the_same_sentence(claim):
    assert overclaims(claim)
    assert overclaims(f"조건 C1~C4 적용. {claim}")
    assert overclaims(f"조건 C1~C4 아래에서 {claim}") == []
