"""관리 화면 브라우저 호환(NFR-COM-05): 관리 대시보드·경로 관제 주요 화면을 Chromium 과 Firefox 에서 연다.

frontend/dist(빌드 결과)를 127.0.0.1 의 임시 정적 서버에 /ui/ 로 올리고, 화면이 부르는 control API(/v1/*, /admin/<자원>)는
브라우저 안에서 화면 시험 고정 자료(frontend/tests/fixtures, 원문 없음)로 돌려준다. 실제 서비스·토큰·열쇠는 쓰지 않는다.
화면마다 제목·핵심 글자가 보이고 잡히지 않은 스크립트 오류(pageerror)가 없어야 한다.

선택 시험이다. N2SF_BROWSER_TESTS=1 일 때만 돈다(기본 pytest 에서는 건너뜀). 준비:
  pip install -r requirements-browser.txt
  python -m playwright install chromium firefox     (브라우저는 사용자 폴더 %LOCALAPPDATA%\\ms-playwright 에 받는다. 저장소에 넣지 않는다)
  cd frontend && npm run build
  N2SF_BROWSER_TESTS=1 python -m pytest -q testkit/scenarios/test_admin_browsers.py
브라우저를 받을 수 없는 환경은 docs/live_demo/GUIDE.md 의 '관리 화면 브라우저 점검표'를 손으로 따른다.
"""
from __future__ import annotations

import base64
import functools
import json
import os
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DIST = ROOT / "frontend" / "dist"
FIXTURES = ROOT / "frontend" / "tests" / "fixtures"
BROWSERS = ("chromium", "firefox")

pytestmark = pytest.mark.skipif(os.environ.get("N2SF_BROWSER_TESTS") != "1", reason="선택 시험(N2SF_BROWSER_TESTS=1, NFR-COM-05)")

# 화면이 부르는 API → 고정 자료(frontend/tests/helpers.ts 의 mockFetch 와 같은 대응)
ROUTES = {
    "/v1/pathmon/flow": "flow.json",
    "/v1/pathmon/ohttp": "ohttp.json",
    "/v1/pathmon/delivery": "delivery.json",
    "/v1/pathmon/rules": "rules.json",
    "/v1/pathmon/actions": "actions.json",
    "/v1/pathmon/conditions": "conditions.json",
    "/v1/pathmon/requests": "requests.json",
    "/v1/approvals": "approvals.json",
    "/v1/policy": "policy.json",
    "/admin/policy": "policy.json",
    "/admin/policy/drafts": "policy_drafts.json",
    "/admin/policy/versions": "policy_versions.json",
    "/admin/dlp-scope": "dlp_scope.json",
    "/v1/experiments": "experiments.json",
    "/v1/observations": "observations.json",
    "/v1/terminals": "terminals.json",
    "/admin/terminal-drafts": "terminal_drafts.json",
    "/v1/verdicts": "verdicts.json",
}

# (화면, 해시 경로, 보여야 하는 글자들)
PAGES = (
    ("admin", "verdicts", ("관리 대시보드", "판정 기록")),
    ("admin", "policy", ("목적지 승인 목록", "릴레이", "relay-co-b")),
    ("admin", "terminals", ("단말 초안 · 2인 승인",)),
    ("pathctl", "flow", ("릴레이 A·B(주 릴레이 relay-a)", "예비 릴레이 relay-b")),
    ("pathctl", "risk", ("위험 규칙", "relay-a → relay-b(운영 주체 relay-co-b)")),
    ("pathctl", "conditions", ("릴레이와 AI 쪽 운영 주체 분리(비공모)", "캡슐 안에 기관 식별 정보 없음")),
    ("pathctl", "ohttp", ("OHTTP 상태",)),
)


def _token() -> str:
    """화면은 토큰 형식만 본다(진위는 control 이 판단). 서명 없는 시험용 값."""
    def part(o: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    return ".".join([part({"alg": "EdDSA", "typ": "JWT"}), part({"realm_access": {"roles": ["n2sf-admin"]}, "exp": 4102444800}), "c2ln"])


class _Static(SimpleHTTPRequestHandler):
    def translate_path(self, path: str) -> str:  # /ui/<rel> 만 dist 에서 낸다
        rel = path.split("?", 1)[0].split("#", 1)[0]
        if not rel.startswith("/ui/"):
            return str(DIST / "__none__")
        return str(DIST / rel[len("/ui/"):])

    def log_message(self, *args) -> None:
        pass


@pytest.fixture(scope="module")
def site():
    if not (DIST / "admin" / "index.html").is_file():
        pytest.fail("frontend/dist 가 없다(cd frontend && npm run build)")
    server = ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(_Static, directory=str(DIST)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture(scope="module")
def playwright_api():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.fail("playwright 가 없다(pip install -r requirements-browser.txt)")
    with sync_playwright() as p:
        yield p


def _fulfil(route) -> None:
    path = "/" + route.request.url.split("://", 1)[1].split("/", 1)[1].split("?", 1)[0]
    name = ROUTES.get(path)
    if name is None:
        route.fulfill(status=404, content_type="application/json", body=json.dumps({"error": "not_found"}))
        return
    route.fulfill(status=200, content_type="application/json", body=(FIXTURES / name).read_text(encoding="utf-8"))


def _api(route) -> None:
    if "/ui/" in route.request.url:  # 화면 정적 파일은 서버로
        route.continue_()
    else:
        _fulfil(route)


@pytest.mark.parametrize("browser_name", BROWSERS)
def test_main_admin_pages_render_without_script_errors(browser_name, site, playwright_api):
    try:
        browser = getattr(playwright_api, browser_name).launch(headless=True)
    except Exception as exc:  # 브라우저를 받지 않은 환경: 점검표로 대신한다
        pytest.fail(f"{browser_name} 를 띄우지 못했다(python -m playwright install {browser_name}): {type(exc).__name__}")
    try:
        context = browser.new_context(locale="ko-KR")
        context.add_init_script(f"window.sessionStorage.setItem('n2sf.ui.token', {json.dumps(_token())});")
        context.route("**/v1/**", _api)
        context.route("**/admin/**", _api)
        page = context.new_page()
        errors: list[str] = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        for app, hash_path, texts in PAGES:
            page.goto(f"{site}/ui/{app}/index.html#/{hash_path}")
            for text in texts:
                page.get_by_text(text, exact=False).first.wait_for(state="visible", timeout=15000)
        assert errors == [], f"{browser_name}: {errors}"
        context.close()
    finally:
        browser.close()
