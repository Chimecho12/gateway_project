"""관리·관제 화면 정적 파일 제공(IF-UI-02·03, w2-dev-c). control 과 pathmon 이 같은 구현을 쓴다.

frontend/ 를 `npm run build` 하면 dist/<화면>/index.html 과 dist/assets/* 가 생긴다. 이 모듈은 그 폴더를
훑어 '제공해도 되는 파일 목록'(상대 경로 → 실제 파일)을 만들고, 요청 경로는 그 목록의 열쇠로만 찾는다.
요청 경로로 파일 시스템 경로를 만들지 않으므로 '..', 인코딩된 구분자, 역슬래시, 절대 경로, NUL 로 폴더 밖을 읽을 수 없다.
화면마다 index.html 이 참조하는 자산(그 자산이 다시 읽는 조각 포함)만 목록에 넣는다. pathmon 은 관리 대시보드 파일을 내지 않는다.

응답에는 CSP·nosniff·Referrer-Policy·frame-ancestors 를 붙인다(R1-L4). style-src 에 'unsafe-inline' 을 두지 않는다:
빌드 결과(dist)의 HTML 에는 인라인 <style>·style 속성이 없고, React 의 style 속성은 CSSOM 으로 적용돼 CSP 대상이 아니다
(시험 UI08 이 dist 와 헤더를 확인한다). 화면은 서버 응답을 HTML 로 해석하지 않는다(dangerouslySetInnerHTML 없음, 시험이 확인).
관리자 토큰은 localStorage 에 두지 않고 탭 단위 sessionStorage 에 둔다(frontend/shared/auth.ts 에 이유).
"""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from starlette.responses import FileResponse, JSONResponse, RedirectResponse, Response

MEDIA_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
}
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
}
_ASSET_IN_HTML = re.compile(r"""(?:src|href)="\.\./assets/([A-Za-z0-9_.-]+)\"""")
_ASSET_IN_JS = re.compile(r"""["'`]\./([A-Za-z0-9_.-]+\.(?:js|css))["'`]""")
_SAFE_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
RESCAN_SECONDS = 2.0


@dataclass(frozen=True)
class Entry:
    path: Path
    media_type: str


def default_root() -> Path:
    return Path(__file__).resolve().parents[2] / "frontend" / "dist"


def build_index(root: Path, apps: tuple[str, ...]) -> dict[str, Entry]:
    """apps 의 index.html 과 그것이 닿는 assets 만 담은 목록. 심볼릭 링크와 폴더 밖 파일은 넣지 않는다."""
    root = root.resolve()
    index: dict[str, Entry] = {}
    assets = root / "assets"

    def add(rel: str, path: Path) -> bool:
        if path.is_symlink() or not path.is_file():
            return False
        real = path.resolve()
        if root not in real.parents:
            return False
        media = MEDIA_TYPES.get(real.suffix.lower())
        if media is None:
            return False
        index[rel] = Entry(real, media)
        return True

    for app in apps:
        if not _SAFE_NAME.match(app):
            continue
        html = root / app / "index.html"
        if not add(f"{app}/index.html", html):
            continue
        queue = list(_ASSET_IN_HTML.findall(html.read_text(encoding="utf-8")))
        seen: set[str] = set()
        while queue:
            name = queue.pop()
            if name in seen or not _SAFE_NAME.match(name):
                continue
            seen.add(name)
            path = assets / name
            if add(f"assets/{name}", path) and path.suffix == ".js":
                queue += _ASSET_IN_JS.findall(path.read_text(encoding="utf-8"))
    return index


class StaticUI:
    """`/ui/{rel}` 요청을 목록에서 찾아 돌려준다. 목록에 없으면 404 이고 파일 시스템을 따로 보지 않는다."""

    def __init__(self, root: Path | None, apps: tuple[str, ...], mount: str = "/ui") -> None:
        self.root = (root or default_root()).resolve()
        self.apps = apps
        self.mount = mount.rstrip("/")
        self._index: dict[str, Entry] = {}
        self._scanned = float("-inf")
        self._lock = threading.Lock()

    def _lookup(self, rel: str) -> Entry | None:
        entry = self._index.get(rel)
        if entry is not None:
            return entry
        with self._lock:  # 빌드를 나중에 한 경우를 위해 가끔 다시 훑는다(요청마다는 아님)
            if time.monotonic() - self._scanned >= RESCAN_SECONDS:
                self._index = build_index(self.root, self.apps) if self.root.is_dir() else {}
                self._scanned = time.monotonic()
        return self._index.get(rel)

    def response(self, rel: str) -> Response:
        if rel in ("", "/"):
            return RedirectResponse(f"{self.mount}/{self.apps[0]}/", status_code=307)
        if rel in self.apps:
            return RedirectResponse(f"{self.mount}/{rel}/", status_code=307)
        if rel.endswith("/"):
            rel += "index.html"
        entry = self._lookup(rel)
        if entry is None:
            built = any(k.endswith("index.html") for k in self._index)
            return JSONResponse({"error": "not_found" if built else "ui_not_built"}, status_code=404, headers=SECURITY_HEADERS)
        cache = "no-cache" if rel.endswith(".html") else "public, max-age=31536000, immutable"
        return FileResponse(entry.path, media_type=entry.media_type, headers={**SECURITY_HEADERS, "Cache-Control": cache})
