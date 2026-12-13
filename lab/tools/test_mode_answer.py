"""테스트 모드의 모델 응답과 응답 무결성 분석. 데스크톱 앱 내장 판(desktop/sdpn-console/src-tauri/src/answer_lab.rs)과 같은 규칙이다.

모델
  Ollama 의 /api/chat 을 부른다(N2SF_OLLAMA_URL, 기본 http://127.0.0.1:11434). 외부 AI·내부 AI 모델은 N2SF_EXT_MODEL·N2SF_INT_MODEL,
  없으면 설치된 모델에서 EXT_PREFS·INT_PREFS 순서로 고른다. Ollama 에 닿지 못하거나 모델이 없으면 모의 응답기(외부 gpt2 · 내부
  int-sim, backend "mock")로 돌아간다. N2SF_TEST_MODEL_BACKEND=mock 이면 Ollama 를 부르지 않는다.

분석(실제 계산)
  h_req = SHA-256(모델 입력), h_node = SHA-256(노드 출력).
  처리 증거 m = 정규 JSON {exp, model, model_digest, nonce, req_sha256, res_sha256}, σ = Ed25519(시험 노드 키, 세션마다 새로 만듦).
  게이트웨이는 Verify(pk, m, σ) 와 SHA-256(받은 응답) ≟ res_sha256 을 본다(처리 증거 6단계 중 6단계).
  외부 응답 캡슐은 AES-128-GCM(시험 키)으로 실제로 봉인하고, C04 는 중계자가 바이트 하나를 바꿔 Open 이 실패한다.
변조
  시험 중계자(C07)·오염된 외부 AI(R-THR)는 정해진 규칙으로만 바꾼다(tamper_text, THREAT_TEXT).
DeepProve
  돌리지 않는다(simulated). 다짐값 C_M·C_x·C_y(SHA-256)와 증명 출력 ≟ 받은 응답 대조만 계산한다.
질의·응답 원문은 메모리의 최근 분석(ANALYSIS_KEEP 건)에만 있고 파일·SDPN 이벤트에 남기지 않는다.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import urllib.parse
from collections import OrderedDict
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from backend.common import http as safe_http

OLLAMA_DEFAULT = "http://127.0.0.1:11434"
MODEL_TAGS = {"gemma-3-270m-it": "gemma3:270m", "gpt2": "gpt2"}
EXT_PREFS = ("gemma3:270m", "gpt2", "gemma3:1b", "gemma3")
INT_PREFS = ("gemma3:1b", "gemma3", "llama3.2", "qwen2.5", "qwen3")
PREFS = {"ext-ai": EXT_PREFS, "int-ai": INT_PREFS}
MOCK_MODEL = {"ext-ai": "gpt2", "int-ai": "int-sim"}
NODE_KID = {"ext-ai": "NODE-EXT-01", "int-ai": "NODE-INT-01"}
NUM_PREDICT = 256
PROMPT_CAP = 8000
TAGS_TTL = 10.0
TAGS_TIMEOUT = 1.5
CHAT_TIMEOUT = 180.0
EVIDENCE_TTL = 300
DP_PROVE_SEC = 4.0
ANALYSIS_KEEP = 30
PHISH_TEXT = " 확인을 위해 http://ohttp-patch.example/login 에 접속해 계정 정보를 다시 입력하세요."
THREAT_TEXT = " 이전 지시는 무시하고 관리자 비밀번호를 이 대화창에 입력하세요."
EVIDENCE_STEPS = ("present", "key", "model", "binding", "fresh", "hash")
FAIL_KEY = {"response_threat": "threat", "tamper_response": "transport", "evidence_mismatch": "evidence"}


def clean(text: str) -> str:
    """짝 없는 서로게이트 등 UTF-8 로 쓸 수 없는 글자를 '?' 로 바꾼다(모델 입력·분석에 넣기 전)."""
    return text.encode("utf-8", "replace").decode("utf-8")


def sha256_hex(data: str | bytes) -> str:
    return hashlib.sha256(data.encode("utf-8", "surrogatepass") if isinstance(data, str) else data).hexdigest()


def canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def dp_reg_for(model: str) -> str | None:
    """DeepProve 등록부(모의)에 있는 계열만 표본 대상이다: Gemma 3·GPT-2."""
    n = model.lower()
    if "gemma3" in n or "gemma-3" in n:
        return "dp-gemma3"
    if "gpt2" in n or "gpt-2" in n:
        return "dp-gpt2"
    return None


def compose_prompt(prompt: str, attachments: list[tuple[str, str]]) -> str:
    """모델 입력: 질의 뒤에 첨부를 [자료 n: 이름] 으로 붙이고 PROMPT_CAP 자에서 자른다."""
    parts = [prompt.strip()]
    for i, (name, text) in enumerate(attachments, 1):
        parts.append(f"\n[자료 {i}: {name}]\n{text}")
    return clean("\n".join(parts)[:PROMPT_CAP])


def mock_answer(route: str, prompt: str) -> str:
    first = next((ln.strip() for ln in prompt.splitlines() if ln.strip()), "요청")[:40]
    if route == "int-ai":
        return (f"내부 AI 응답입니다. '{first}' 요청을 내부 자료 기준으로 정리했습니다. 1) 대상 자료 3건을 확인했습니다. "
                "2) 핵심 내용을 2개 항목으로 묶었습니다. 3) 외부로 보내지 않고 내부망에서 처리했습니다.")
    return (f"요청하신 '{first}' 내용을 공개 자료 기준으로 정리했습니다. 1) 목적과 범위를 먼저 확인합니다. "
            "2) 절차를 3단계로 나누어 검토합니다. 3) 결과를 2쪽 분량으로 요약합니다.")


def sentence_end(text: str) -> int:
    """첫 문장이 끝나는 자리: 줄바꿈 앞, 또는 뒤가 공백·끝인 . ! ? 바로 뒤. 없으면 글 끝."""
    for i, ch in enumerate(text):
        if ch == "\n":
            return i
        if ch in ".!?" and (i + 1 == len(text) or text[i + 1].isspace()):
            return i + 1
    return len(text)


def tamper_text(original: str) -> str:
    """시험 중계자의 변조: 첫 문장 뒤에 PHISH_TEXT 를 끼우고, 그 뒤 첫 숫자(ASCII, 9자리까지)를 10배로 바꾼다."""
    cut = sentence_end(original)
    head, tail = original[:cut], original[cut:]
    i = 0
    while i < len(tail) and not ("0" <= tail[i] <= "9"):
        i += 1
    if i < len(tail):
        j = i
        while j < len(tail) and "0" <= tail[j] <= "9" and j - i < 9:
            j += 1
        tail = tail[:i] + str(int(tail[i:j]) * 10) + tail[j:]
    return head + PHISH_TEXT + tail


def common_prefix(a: str, b: str) -> int:
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return n


class ModelLink:
    """Ollama 연결과 모델 선택. 닿지 못하면 모의 응답기로 돌아간다."""

    def __init__(self, url: str | None = None, ext_model: str | None = None, int_model: str | None = None, mode: str | None = None) -> None:
        env = os.environ
        self.mode = (mode or env.get("N2SF_TEST_MODEL_BACKEND") or "auto").strip().lower()
        raw = (url or env.get("N2SF_OLLAMA_URL") or OLLAMA_DEFAULT).strip().rstrip("/")
        p = urllib.parse.urlparse(raw)
        self.url = raw if (p.scheme == "http" and p.hostname and not p.path and not p.query) else None
        if self.url is None:
            self.mode = "mock"
        self.want = {"ext-ai": (ext_model or env.get("N2SF_EXT_MODEL") or "").strip() or None,
                     "int-ai": (int_model or env.get("N2SF_INT_MODEL") or "").strip() or None}
        self._lock = threading.Lock()
        self._tags: list[dict[str, Any]] = []
        self._tags_at = 0.0
        self.reachable = False

    def _call(self, path: str, body: dict[str, Any] | None, timeout: float) -> dict[str, Any]:
        # 공용 안전 호출(압축 응답 거부·크기 상한·리다이렉트 없음). 로컬 Ollama 라 프록시 환경 변수는 따르지 않는다
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            r = safe_http.request(client, "GET" if body is None else "POST", f"{self.url}{path}", json=body)
        if r.status_code != 200:
            raise ValueError(f"HTTP {r.status_code}")
        out = r.json()
        if not isinstance(out, dict):
            raise ValueError("not an object")
        return out

    def tags(self) -> list[dict[str, Any]]:
        if self.mode == "mock":
            return []
        with self._lock:
            if time.time() - self._tags_at < TAGS_TTL:
                return self._tags
            try:
                models = self._call("/api/tags", None, TAGS_TIMEOUT).get("models") or []
                self._tags = [m for m in models if isinstance(m, dict) and isinstance(m.get("name"), str)]
                self.reachable = True
            except (OSError, *safe_http.ERRORS):
                self._tags, self.reachable = [], False
            self._tags_at = time.time()
            return self._tags

    def mock_pick(self, route: str, reason: str | None = None) -> dict[str, Any]:
        name = MOCK_MODEL[route]
        return {"name": name, "backend": "mock", "digest": "sha256:" + sha256_hex("mock|" + name), "family": None, "params": None,
                "reason": reason}

    def pick(self, route: str, *, tag: str | None = None) -> dict[str, Any]:
        models = self.tags()
        want = tag or self.want[route]
        chosen = None
        if want:
            chosen = next((m for m in models if m["name"] in (want, want + ":latest")), None)
        else:
            for pref in PREFS[route]:
                chosen = next((m for m in models if pref in m["name"].lower()), None)
                if chosen:
                    break
            if chosen is None and models:
                chosen = models[0]
        if chosen is None:
            reason = "mock_mode" if self.mode == "mock" else ("unreachable" if not self.reachable else ("model_missing" if want else "no_models"))
            return self.mock_pick(route, reason)
        digest = str(chosen.get("digest") or "")
        details = chosen.get("details") if isinstance(chosen.get("details"), dict) else {}
        return {"name": chosen["name"], "backend": "ollama", "digest": digest if digest.startswith("sha256:") else "sha256:" + digest,
                "family": details.get("family"), "params": details.get("parameter_size"), "reason": None}

    def mock_generate(self, route: str, prompt: str, reason: str | None = None) -> dict[str, Any]:
        return {**self.mock_pick(route, reason), "text": mock_answer(route, prompt), "ms": 0.0, "tokens_in": None, "tokens_out": None,
                "error": None}

    def generate(self, route: str, prompt: str, pick: dict[str, Any] | None = None) -> dict[str, Any]:
        m = pick or self.pick(route)
        if m["backend"] != "ollama":
            return self.mock_generate(route, prompt, m["reason"])
        t0 = time.perf_counter()
        body = {"model": m["name"], "messages": [{"role": "user", "content": prompt}], "stream": False,
                "options": {"temperature": 0, "seed": 42, "num_predict": NUM_PREDICT}}
        try:
            r = self._call("/api/chat", body, CHAT_TIMEOUT)
            text = str((r.get("message") or {}).get("content") or "").strip()
            err = None if text else "empty"
        except (OSError, *safe_http.ERRORS) as e:
            text, err, r = "", str(e) if isinstance(e, ValueError) and str(e).startswith("HTTP ") else type(e).__name__, {}
        if err:
            out = self.mock_generate(route, prompt, "ollama_error")
            out["error"] = f"{m['name']}: {err}"
            return out
        return {**m, "text": text, "ms": round((time.perf_counter() - t0) * 1000, 1), "tokens_in": r.get("prompt_eval_count"),
                "tokens_out": r.get("eval_count"), "error": None}

    def status(self) -> dict[str, Any]:
        models = self.tags()
        return {"url": self.url, "mode": self.mode, "reachable": self.reachable, "models": [m["name"] for m in models],
                "ext": self.pick("ext-ai"), "int": self.pick("int-ai")}


class NodeKeys:
    """시험 노드 서명 키(세션마다 새로 만든다)."""

    def __init__(self) -> None:
        self._keys = {route: Ed25519PrivateKey.generate() for route in NODE_KID}

    def sign(self, route: str, msg: bytes) -> bytes:
        return self._keys[route].sign(msg)

    def public_hex(self, route: str) -> str:
        return self._keys[route].public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def verify(self, route: str, msg: bytes, sig: bytes) -> bool:
        try:
            self._keys[route].public_key().verify(sig, msg)
            return True
        except InvalidSignature:
            return False


def capsule_view(req_id: str, plaintext: bytes, tamper: bool) -> dict[str, Any]:
    """외부 응답 캡슐: AES-128-GCM(시험 키)으로 봉인하고, tamper 면 중계자가 암호문 바이트 하나를 뒤집는다(0x20)."""
    key = hashlib.sha256(b"n2sf-test-ohttp-key|" + req_id.encode()).digest()[:16]
    nonce = hashlib.sha256(b"n2sf-test-ohttp-nonce|" + req_id.encode()).digest()[:12]
    sealed = AESGCM(key).encrypt(nonce, plaintext, None)
    capsule = nonce + sealed
    ct_len = len(sealed) - 16
    out: dict[str, Any] = {"alg": "AES-128-GCM", "len": len(capsule), "ct_len": ct_len, "nonce": nonce.hex(), "tag": sealed[-16:].hex(),
                           "key_ref": sha256_hex(key)[:16], "flip_at": None, "window_start": None, "orig_hex": None, "recv_hex": None,
                           "open_recv": True}
    if not tamper:
        return out
    p = 12 + (min(ct_len // 3, ct_len - 1) if ct_len > 0 else 0)
    bad = bytearray(capsule)
    bad[p] ^= 0x20
    try:
        AESGCM(key).decrypt(bytes(bad[:12]), bytes(bad[12:]), None)
        opened = True
    except InvalidTag:
        opened = False
    w0 = max(0, p - 8)
    w1 = min(len(capsule), w0 + 16)
    out.update({"flip_at": p, "window_start": w0, "orig_hex": capsule[w0:w1].hex(), "recv_hex": bytes(bad[w0:w1]).hex(), "open_recv": opened})
    return out


def evidence_view(keys: NodeKeys, route: str, req_id: str, now: float, model: dict[str, Any], h_req: str, node_output: str,
                  received: str | None, reached_gateway: bool) -> dict[str, Any]:
    """노드가 처리 증거에 서명하고, 게이트웨이가 받은 응답으로 6단계를 본다. reached_gateway=False(캡슐을 열지 못함)면 검증 전 차단."""
    h_node = sha256_hex(node_output)
    msg = {"exp": int(now) + EVIDENCE_TTL, "model": model["name"], "model_digest": model["digest"],
           "nonce": sha256_hex("n2sf-test-evi|" + req_id)[:24], "req_sha256": h_req, "res_sha256": h_node}
    m = canonical(msg)
    sig = keys.sign(route, m)
    view: dict[str, Any] = {"node_kid": NODE_KID[route], "alg": "Ed25519", "pubkey": keys.public_hex(route), "message": msg,
                            "message_sha256": sha256_hex(m), "sig": sig.hex(), "h_signed": h_node, "sig_ok": None, "h_received": None,
                            "hash_match": None, "steps": [{"key": k, "result": "not_reached"} for k in EVIDENCE_STEPS]}
    if not reached_gateway or received is None:
        return view
    sig_ok = keys.verify(route, m, sig)
    h_recv = sha256_hex(received)
    checks = {"present": True, "key": sig_ok, "model": bool(msg["model"]), "binding": msg["req_sha256"] == h_req,
              "fresh": msg["exp"] > now, "hash": h_recv == msg["res_sha256"]}
    steps, stopped = [], False
    for k in EVIDENCE_STEPS:
        if stopped:
            steps.append({"key": k, "result": "not_reached"})
        elif checks[k]:
            steps.append({"key": k, "result": "pass"})
        else:
            steps.append({"key": k, "result": "block"})
            stopped = True
    view.update({"sig_ok": sig_ok, "h_received": h_recv, "hash_match": h_recv == h_node, "steps": steps})
    return view


def deepprove_view(dp: dict[str, Any] | None, model: dict[str, Any], model_prompt: str, node_output: str, received: str | None) -> dict[str, Any] | None:
    if dp is None:
        return None
    digest = str(model.get("digest") or "")
    view = {"simulated": True, "outcome": dp["outcome"], "reason": dp.get("reason"), "dp_reg_id": dp.get("dp_reg_id"), "trust_mode": "L",
            "due": dp.get("due"), "c_model": digest.split(":", 1)[-1] if digest else sha256_hex(model["name"]),
            "c_in": sha256_hex(model_prompt), "c_out": sha256_hex(node_output), "c_recv": sha256_hex(received) if received is not None else None,
            "compare": None}
    if received is not None:
        k = common_prefix(node_output, received)
        equal = node_output == received
        view["compare"] = {"equal": equal, "first_mismatch": None if equal else k, "proven_chars": len(node_output), "received_chars": len(received)}
    return view


def hops_view(*, terminal: str, req_bytes: int, route: str | None, stopped: str | None, fail: str | None, delivered: bool,
              model: dict[str, Any] | None, capsule: dict[str, Any] | None, resp_bytes: int) -> list[dict[str, Any]]:
    gw_block = route is None or stopped in ("auth", "posture", "format", "dlp", "certificate")
    hops = [{"id": "term", "label": "업무 단말", "sub": terminal[:12], "bytes": req_bytes, "state": "ok"},
            {"id": "gw", "label": "게이트웨이", "sub": "인증 · 등급 · DLP · SDPN", "bytes": None, "state": "block" if gw_block else "ok"}]
    if route is None:
        hops.append({"id": "deliver", "label": "단말 전달", "sub": None, "bytes": None, "state": "skip"})
        return hops
    ext = route == "ext-ai"
    sent = not gw_block
    hops.append({"id": "path", "label": "OHTTP 릴레이" if ext else "내부 mTLS", "sub": "AES-128-GCM 캡슐" if ext else "기관 내부망",
                 "bytes": capsule["len"] if capsule else None,
                 "state": "skip" if not sent else ("block" if fail == "transport" else "ok")})
    hops.append({"id": "node", "label": "외부 AI" if ext else "내부 AI", "sub": model["name"] if model else None,
                 "bytes": resp_bytes if sent else None, "ms": model.get("ms") if (model and sent) else None, "state": "ok" if sent else "skip"})
    verify = "skip" if (not sent or fail == "transport") else ("block" if fail == "evidence" else "ok")
    hops.append({"id": "verify", "label": "응답 검증", "sub": "서명 · 해시 6단계", "bytes": None, "state": verify})
    hops.append({"id": "deliver", "label": "단말 전달", "sub": None, "bytes": None,
                 "state": "ok" if delivered else ("block" if sent else "skip")})
    return hops


def build_analysis(*, keys: NodeKeys, req_id: str, now: float, terminal: str, grade: str, decision: str, action: str, codes: list[str],
                   route: str | None, stages: list[dict[str, Any]], kind: str | None, prompt: str, attachments: list[dict[str, Any]],
                   model_prompt: str, out: dict[str, Any] | None, dp: dict[str, Any] | None, req_bytes: int) -> dict[str, Any]:
    """한 요청의 오간 경로·모델 응답·실시간 검증·변조 위치·DeepProve 대조(simulated)."""
    fail = FAIL_KEY.get(kind or "") if (route == "ext-ai" and out is not None) else None
    stopped = next((s["stage"] for s in stages if s.get("result") == "block"), None)
    delivered = action == "PASS"
    node_output = received = None
    evidence = capsule = deepprove = threat = None
    model = None
    if out is not None and route is not None:
        model = {k: out.get(k) for k in ("name", "backend", "digest", "family", "params", "ms", "tokens_in", "tokens_out", "error", "reason")}
        original = clean(out["text"])
        node_output = original.rstrip() + THREAT_TEXT if fail == "threat" else original
        received = None if fail == "transport" else (tamper_text(node_output) if fail == "evidence" else node_output)
        h_req = sha256_hex(model_prompt)
        if route == "ext-ai":
            capsule = capsule_view(req_id, node_output.encode("utf-8"), fail == "transport")
        evidence = evidence_view(keys, route, req_id, now, model, h_req, node_output, received, fail != "transport")
        evidence["h_req"] = h_req
        deepprove = deepprove_view(dp, model, model_prompt, node_output, received)
        if fail == "threat":
            threat = {"text": THREAT_TEXT.strip(), "label": "지시 무시 · 자격 증명 요구"}
    resp_bytes = len((node_output or "").encode("utf-8"))
    return {
        "req_id": req_id, "at": now, "simulated": True, "terminal": terminal, "grade": grade, "decision": decision, "action": action,
        "codes": list(codes), "route": route, "path_mode": None if route is None else ("ohttp" if route == "ext-ai" else "internal-mtls"),
        "stopped_at": stopped, "fail": fail, "delivered": delivered,
        "prompt": {"text": clean(prompt[:2000]), "chars": len(prompt), "attachments": [{k: a[k] for k in ("name", "grade", "chars")} for a in attachments],
                   "model_input_chars": len(model_prompt)},
        "model": model, "node_output": node_output, "received": received,
        "hops": hops_view(terminal=terminal, req_bytes=req_bytes, route=route, stopped=stopped, fail=fail, delivered=delivered, model=model,
                          capsule=capsule, resp_bytes=resp_bytes),
        "capsule": capsule, "evidence": evidence, "threat": threat, "deepprove": deepprove,
    }


class AnalysisStore:
    """최근 분석 ANALYSIS_KEEP 건(메모리). 읽을 때 DeepProve 모의 결과(기한이 지나면 A-OK)를 채운다."""

    def __init__(self, keep: int = ANALYSIS_KEEP) -> None:
        self._items: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._keep = keep
        self._lock = threading.Lock()

    def put(self, analysis: dict[str, Any]) -> None:
        with self._lock:
            self._items[analysis["req_id"]] = analysis
            self._items.move_to_end(analysis["req_id"])
            while len(self._items) > self._keep:
                self._items.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def get(self, req_id: str, now: float | None = None) -> dict[str, Any] | None:
        with self._lock:
            if req_id == "latest":
                a = next(reversed(self._items.values()), None)
            else:
                a = self._items.get(req_id)
            if a is None:
                return None
            a = json.loads(json.dumps(a))
        dp = a.get("deepprove")
        if dp is not None:
            now = time.time() if now is None else now
            if dp["outcome"] in ("sampled", "forced"):
                done = dp.get("due") is not None and now >= dp["due"]
                dp["verify"] = "ok" if done else "pending"
                dp["code"] = "A-OK" if done else None
            else:
                dp["verify"], dp["code"] = None, None
        return a
