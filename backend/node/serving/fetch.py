"""고정 리비전 모델 내려받기(노드 이미지 빌드 또는 실험자 PC 에서만 쓴다).

  python -m backend.node.serving.fetch gpt2 --out lab/models/hf/gpt2
  python -m backend.node.serving.fetch distilgpt2 --out lab/models/hf/distilgpt2
  python -m backend.node.serving.fetch gemma3 --out lab/models/hf/gemma-3-270m-it   (약관에 동의한 계정의 Read 토큰 필요)
  python -m backend.node.serving.fetch gemma3 --check-token                         (토큰 있음/없음과 HTTP 상태만 본다)
huggingface_hub 가 필요하다(requirements-node.txt). 모델마다 정해 둔 파일(engine.Pin.files: safetensors 와 토크나이저·대화 형식
파일)만 받고, model.safetensors 의 SHA-256 과 크기를 고정값(공식 저장소의 LFS oid)과 대조해 다르면 지운다.
내려받은 가중치는 커밋하지 않는다(.gitignore 의 lab/models/hf/).

Hugging Face 토큰(약관 동의가 필요한 저장소, 지금은 gemma3 만):
  읽는 곳은 HF_TOKEN 환경 변수, 그다음 HF_TOKEN_PATH 가 가리키는 파일(n2sf.ps1 build 가 PC 의
  %USERPROFILE%\\.cache\\huggingface\\token 을 컨테이너에 읽기 전용으로 붙인 곳), 그다음 ~/.cache/huggingface/token 이다.
  토큰은 그 저장소의 내려받기 요청에만 쓰고(공개 저장소 요청에는 보내지 않는다) 출력·기록·파일 어디에도 남기지 않는다.
  출력은 '있음/없음', 읽은 곳의 이름, HTTP 상태뿐이다.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from backend.node.weights import weights_sha256

from .engine import PINS, WEIGHTS_FILE

TOKEN_FILE_HINT = r"%USERPROFILE%\.cache\huggingface\token"
EXIT_NO_TOKEN, EXIT_DENIED = 4, 5


def read_token() -> tuple[str | None, str]:
    """(토큰, 읽은 곳의 이름). 값은 돌려주기만 하고 출력하지 않는다."""
    value = os.environ.get("HF_TOKEN", "").strip()
    if value:
        return value, "환경 변수 HF_TOKEN"
    for path, label in ((os.environ.get("HF_TOKEN_PATH", ""), "HF_TOKEN_PATH 파일"),
                        (str(Path.home() / ".cache" / "huggingface" / "token"), "~/.cache/huggingface/token")):
        if path and Path(path).is_file():
            value = Path(path).read_text(encoding="utf-8", errors="replace").strip()
            if value:
                return value, label
    return None, "없음"


def page_of(name: str) -> str:
    return f"https://huggingface.co/{PINS[name].repo_id}"


def advice(name: str, status: int | None) -> str:
    """401/403·토큰 없음을 한국어로(토큰 값은 넣지 않는다)."""
    base = f"모델 페이지({page_of(name)})에서 약관에 동의하고 Read 토큰을 {TOKEN_FILE_HINT} 에 저장하세요(또는 HF_TOKEN 환경 변수)."
    if status is None:
        return f"{name}: Hugging Face 토큰이 없다. {base}"
    if status == 401:
        return f"{name}: Hugging Face 가 토큰을 받지 않았다(HTTP 401: 토큰이 틀렸거나 만료·삭제됨). {base}"
    if status == 403:
        return f"{name}: 이 계정은 아직 이 모델을 받을 수 없다(HTTP 403: 약관 미동의 또는 승인 대기). {base}"
    return f"{name}: 내려받기 실패(HTTP {status})."


def _status_of(exc: Exception) -> int | None:
    resp = getattr(exc, "response", None)
    code = getattr(resp, "status_code", None)
    return int(code) if isinstance(code, int) else None


def token_for(name: str) -> str | bool:
    """게이트 저장소면 토큰(없으면 SystemExit 4), 공개 저장소면 False(토큰을 보내지 않는다)."""
    if not PINS[name].gated:
        return False
    token, _ = read_token()
    if not token:
        print(advice(name, None), file=sys.stderr)
        raise SystemExit(EXIT_NO_TOKEN)
    return token


def check_token(name: str) -> int:
    """토큰 있음/없음과 config.json 요청의 HTTP 상태만 출력한다."""
    from huggingface_hub import get_hf_file_metadata, hf_hub_url
    from huggingface_hub.errors import HfHubHTTPError

    pin = PINS[name]
    token, where = read_token()
    print(f"토큰: {'있음(' + where + ')' if token else '없음'}")
    if pin.gated and not token:
        print(advice(name, None), file=sys.stderr)
        return EXIT_NO_TOKEN
    try:
        get_hf_file_metadata(hf_hub_url(pin.repo_id, "config.json", revision=pin.revision), token=token if pin.gated else False)
    except HfHubHTTPError as exc:
        status = _status_of(exc)
        print(f"{pin.repo_id} config.json: HTTP {status}")
        print(advice(name, status), file=sys.stderr)
        return EXIT_DENIED if status in (401, 403) else 1
    print(f"{pin.repo_id} config.json: HTTP 200(받을 수 있음)")
    return 0


def fetch(name: str, out: Path) -> str:
    from huggingface_hub import snapshot_download
    from huggingface_hub.errors import HfHubHTTPError

    pin = PINS[name]
    token = token_for(name)
    out.mkdir(parents=True, exist_ok=True)
    try:
        snapshot_download(repo_id=pin.repo_id, revision=pin.revision, local_dir=str(out), allow_patterns=list(pin.files), token=token)
    except HfHubHTTPError as exc:  # 예외 글에는 주소·요청 번호가 들어 있을 수 있어 상태만 쓴다
        status = _status_of(exc)
        print(advice(name, status), file=sys.stderr)
        raise SystemExit(EXIT_DENIED if status in (401, 403) else 1) from None
    finally:
        token = None
    weights = out / WEIGHTS_FILE
    sha = weights_sha256(weights)
    if sha != pin.weights_sha256 or weights.stat().st_size != pin.weights_bytes:
        weights.unlink(missing_ok=True)
        raise SystemExit(f"{name}: 가중치 해시 불일치({sha}), 파일을 지웠다")
    return sha


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("name", choices=sorted(PINS))
    ap.add_argument("--out")
    ap.add_argument("--check-token", action="store_true", help="토큰 있음/없음과 HTTP 상태만(내려받지 않음)")
    a = ap.parse_args()
    if a.check_token:
        sys.exit(check_token(a.name))
    if not a.out:
        ap.error("--out 이 필요하다")
    sha = fetch(a.name, Path(a.out))
    pin = PINS[a.name]
    print(f"{a.name} {pin.revision} model.safetensors sha256={sha} ({pin.license})")
    sys.exit(0)


if __name__ == "__main__":
    main()
