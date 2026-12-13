#!/usr/bin/env python3
"""팀 PC 사후 표본 감사 도구(DeepProve 추가 환경 구성 가이드 4-3 의 dptools.py 수정판, trust_mode L).

가이드 판과 달라진 것
  - 창 크기: one-shot 에 넘기는 프롬프트를 DeepProve 처럼(add_special_tokens=True) 다시 토큰화해 묶음의 input_ids 와 같은지 먼저
    본다. Gemma 3 의 모델 입력은 글자 '<bos>' 로 시작하고 DeepProve 토크나이저가 BOS 를 또 붙이므로, one-shot 프롬프트에서는
    그 앞머리를 뺀다(models.json strip_prefix). 창 = 그 토큰 수 + 묶음의 gen.max_new_tokens 이고 묶음의 window·등록 용량과 맞아야 한다.
  - 모델별 등록부: models.json 의 모델 키(gpt2, gemma3)마다 dp_reg_id·용량·멈춤 ID·대조 규칙을 둔다. 리비전·가중치 해시는 고정값.
  - Gemma 3: 멈춤 ID 106·1, 대조는 <end_of_turn>(106) 뒤 증명 쪽 이어짐만 허용(backend.audit.classify 의 좁은 규칙).
  - 묶음·결과: 게이트웨이 묶음(age 암호문, AUDIT-EXPORT-01 서명, recipient_fps)을 열어 확인하고, 결과는 IF-DP-08 1판을
    AUDIT-RESULT-01 로 서명한다. 판정 규칙(compare_text·sample_code)과 기준선 통계는 저장소의 backend 모듈을 그대로 쓴다.
  - 출력 비교는 글 비교가 아니라 서빙 출력 ID 와 증명 파일 llm_response 의 토큰 단위 대조(첫 불일치 위치·일치 길이)다.

하위 명령(누가 쓰는지는 README.md 표)
  models     승인 모델 표                          fetch      고정 리비전으로 내려받기(Hugging Face)
  model      모델 파일 해시 대조·기록               agekey     전달용 age 키 쌍(age-keygen 이 없을 때)
  resultkey  결과 서명 열쇠(AUDIT-RESULT-01)        unpack     묶음 해시·복호화·서명·수신자 확인 → 작업 폴더
  check      묶음 서명·수신자 다시 확인(검증자)     prep       one-shot 프롬프트·창·결속 확인
  window     창 크기(가이드 판 인자도 받음)         gen        승인 실수 모델로 탐욕 생성(대리 표본)
  aux        보조 판정(서빙 출력 = 승인 실수 모델 출력?) ids        extract-logits 입력 토큰
  diag       extract-logits 진단                    head       증명 파일 앞부분
  compare    서빙 출력과 증명 출력 대조              result     결과 JSON 만들고 서명
  manifest   결과 해시 목록                          registry   게이트웨이 등록부 항목(IF-DP-01)·팀 PC 등록 기록
  baseline   기준선 통계(Clopper–Pearson u, m*)      perf       time -v 로그 집계·하루 상한
  purge      기한 지난 증명 파일 삭제(해시 장부)      timelog    time -v 로그에서 시간·최대 메모리

증명 파일 읽기(head)는 증명 앞에 기록되는 필드만 읽는다(가이드 4-3 과 같은 배치: DPLLMPF1 + bincode 2 varint).
DeepProve 코드를 복사하거나 링크하지 않는다. 비밀 열쇠·RNG_SEED·토큰 값은 화면과 기록에 쓰지 않는다.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import re
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

KIT = Path(__file__).resolve().parent


def _add_lib() -> None:
    """팀 PC 에서는 꾸러미의 lib/(저장소 backend 모듈 사본), 저장소 안에서는 저장소 뿌리를 쓴다."""
    lib = KIT / "lib"
    if (lib / "backend").is_dir():
        sys.path.insert(0, str(lib))
        return
    root = KIT.parents[1]
    if (root / "backend").is_dir():
        sys.path.insert(0, str(root))


_add_lib()

from backend.audit import agefile  # noqa: E402
from backend.audit import baseline as stats  # noqa: E402
from backend.audit.classify import compare_text, sample_code  # noqa: E402
from backend.common import tokenizer as toks  # noqa: E402
from backend.common.canonical import canonical_json, hash_obj, sha256_hex  # noqa: E402

PROOF_MAGIC = b"DPLLMPF1"
RESULT_KID = "AUDIT-RESULT-01"
MANIFEST = "xfer-manifest.sha256"
KST = timezone(timedelta(hours=9))
SID = re.compile(r"^smp-[0-9]{8}-[0-9]{4}$")
GREEDY = {"do_sample": False, "num_beams": 1, "temperature": 0, "min_new_tokens": None, "ignore_eos": False}  # 결정 7


class Fail(SystemExit):
    """사람에게 보일 한 줄과 종료 코드."""

    def __init__(self, message: str, code: int = 2) -> None:
        print(f"dptools: {message}", file=sys.stderr)
        super().__init__(code)


# ---------------------------------------------------------------------------------------------------------------------------
# 공통
# ---------------------------------------------------------------------------------------------------------------------------
def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_json(path, obj, mode: int | None = None) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{os.urandom(4).hex()}.tmp")  # 동시 실행이 같은 임시 파일을 쓰지 않게(W4 C-L9)
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, path)
    if mode is not None:
        os.chmod(path, mode)


def print_json(obj) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, indent=1) + "\n")


def sha256_file(path) -> str:
    return toks.file_sha256(Path(path))


def sha256_concat(paths, chunk=1 << 20) -> str:
    """파일을 이어 읽은 SHA-256(DeepProve SetupId 의 모델 다이제스트: model.safetensors 뒤에 config.json)."""
    h = hashlib.sha256()
    for path in paths:
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(chunk), b""):
                h.update(block)
    return h.hexdigest()


def now() -> float:
    """시험은 DP_NOW(초)로 시계를 고정한다."""
    return float(os.environ.get("DP_NOW") or time.time())


def iso_now() -> str:
    return datetime.fromtimestamp(now(), KST).isoformat(timespec="seconds")


def self_sha256() -> str:
    return sha256_file(Path(__file__))


def deepprove_commit() -> str:
    path = Path(os.environ.get("DP_COMMIT_FILE", "/opt/dp/BUILD-COMMIT.txt"))
    try:
        return path.read_text(encoding="ascii").strip()[:64] or "unknown"
    except OSError:
        return "unknown"


def load_models(path=None) -> dict:
    p = Path(path or os.environ.get("DP_MODELS") or KIT / "models.json")
    return read_json(p)["models"]


def model_of(models: dict, key: str | None = None, reg: str | None = None) -> tuple[str, dict]:
    if key is not None:
        if key not in models:
            raise Fail(f"모델 키가 승인 모델 표에 없다: {key}")
        return key, models[key]
    for k, m in models.items():
        if m["dp_reg_id"] == reg:
            return k, m
    raise Fail(f"등록 ID 가 승인 모델 표에 없다: {reg}")


def load_tokenizer(path):
    return toks.load_file(Path(path))


def dp_encode(tok, text: str) -> list[int]:
    """DeepProve HFTokenizer::tokenize 와 같은 토큰(add_special_tokens = true)."""
    return tok.encode(text, add_special_tokens=True)


def dp_detok(tok):
    """DeepProve HFTokenizer::detokenize 와 같은 글(특수 토큰 빼고, 앞 공백 하나 지움)."""
    def run(ids):
        text = tok.decode(list(ids), skip_special_tokens=True)
        return text[1:] if text.startswith(" ") else text
    return run


def oneshot_prompt(model_input: str, m: dict) -> str:
    """one-shot --prompt 에 넘길 글. DeepProve 가 BOS 를 붙이는 모델은 모델 입력의 BOS 글자를 뺀다(Gemma 3 의 '<bos>')."""
    prefix = m.get("strip_prefix") or ""
    return model_input[len(prefix):] if prefix and model_input.startswith(prefix) else model_input


# ---------------------------------------------------------------------------------------------------------------------------
# 묶음
# ---------------------------------------------------------------------------------------------------------------------------
def load_ring(path):
    from backend.common.signing import KeyRing, VerifyKey

    doc = read_json(path)
    return KeyRing([VerifyKey.from_record(r) for r in (doc if isinstance(doc, list) else [doc])])


def my_fp(pub_path) -> str:
    rec = [line.strip() for line in Path(pub_path).read_text(encoding="utf-8").splitlines() if line.strip().startswith("age1")]
    if len(rec) != 1:
        raise Fail("전달 공개키 파일에 age1 줄이 하나여야 한다")
    return sha256_hex(rec[0].encode("ascii"))


def check_envelope(env: dict, ring, fp: str, *, allow_expired: bool = False) -> dict:
    """묶음 서명(AUDIT-EXPORT-01)·이 팀 PC 앞 수신자·기한을 본다. 어긋나면 Fail(묶음을 쓰지 않는다)."""
    if not isinstance(env, dict) or not isinstance(env.get("bundle"), dict) or not isinstance(env.get("sig"), dict):
        raise Fail("묶음 봉투 형식이 아니다", 3)
    b, sig = env["bundle"], env["sig"]
    if not ring.verify(sig.get("key_id"), canonical_json(b), sig.get("value")):
        raise Fail("묶음 서명이 게이트웨이 내보내기 키와 맞지 않는다", 3)
    if fp not in b.get("recipient_fps", []):
        raise Fail("이 팀 PC 앞으로 서명된 묶음이 아니다(수신자 지문 없음)", 3)
    if b.get("bundle_version") != "1" or not SID.match(str(b.get("sample_id", ""))):
        raise Fail("묶음 판 또는 표본 ID 형식이 다르다", 3)
    if not allow_expired:
        try:
            expired = datetime.fromisoformat(b["expires_at"]).timestamp() <= now()
        except (KeyError, ValueError) as exc:
            raise Fail("묶음 기한 형식이 다르다", 3) from exc
        if expired:
            raise Fail(f"보관 기한이 지난 묶음이다({b['sample_id']}). 게이트웨이가 A-EXP 로 닫는다", 4)
    return b


def bundle_of(path) -> tuple[dict, dict]:
    env = read_json(path)
    return env, env["bundle"]


# ---------------------------------------------------------------------------------------------------------------------------
# 증명 파일 앞부분(bincode 2 standard: little endian, varint)
# ---------------------------------------------------------------------------------------------------------------------------
class Reader:
    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.data, self.pos = data, pos

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("proof file ends early")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def varint(self) -> int:
        first = self.take(1)[0]
        if first < 251:
            return first
        width = {251: 2, 252: 4, 253: 8, 254: 16}.get(first)
        if width is None:
            raise ValueError(f"invalid varint marker {first}")
        return int.from_bytes(self.take(width), "little")

    def string(self) -> str:
        return self.take(self.varint()).decode("utf-8")

    def option_string(self):
        tag = self.take(1)[0]
        if tag == 0:
            return None
        if tag == 1:
            return self.string()
        raise ValueError(f"invalid option tag {tag}")


def read_proof_head(path) -> dict:
    with open(path, "rb") as f:
        data = f.read(1 << 22)
    if not data.startswith(PROOF_MAGIC):
        raise ValueError("not a one-shot proof file (magic DPLLMPF1 missing)")
    r = Reader(data, len(PROOF_MAGIC))
    model_name = r.string()
    prompt = r.string()
    tokens = [r.varint() for _ in range(r.varint())]
    llm_response = r.option_string()
    return {"model_name": model_name, "prompt": prompt, "tokens": tokens, "llm_response": llm_response}


# ---------------------------------------------------------------------------------------------------------------------------
# 모델 파일
# ---------------------------------------------------------------------------------------------------------------------------
MODEL_FILES = ("model.safetensors", "config.json", "tokenizer.json")


def model_hashes(model_dir: Path) -> dict:
    return {n: sha256_file(model_dir / n) for n in MODEL_FILES}


def check_model_dir(model_dir: Path, m: dict, record: Path | None = None) -> dict:
    """고정 해시(models.json)와 대조한다. 고정값이 null 인 파일은 첫 기록(record)과 대조한다."""
    got = model_hashes(model_dir)
    pinned = dict(m["files"])
    if record is not None and record.is_file():
        for line in record.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 2 and pinned.get(parts[1].lstrip("*")) is None:
                pinned[parts[1].lstrip("*")] = parts[0]
    bad = [n for n in MODEL_FILES if pinned.get(n) is not None and pinned[n] != got[n]]
    if bad:
        raise Fail("모델 파일 해시가 고정값과 다르다: " + ", ".join(bad), 5)
    return got


def is_mock_model(model_dir: Path) -> bool:
    try:
        return read_json(Path(model_dir) / "config.json").get("model_type") == "n2sf-mock"
    except (OSError, ValueError):
        return False


def float_generate(model_dir: Path, m: dict, input_ids: list[int], new: int) -> list[int]:
    """승인 실수 모델로 순수 탐욕 생성(결정 7: EOS 에서 멈춤, min_new_tokens 없음). 모의 모델은 모의 문형."""
    tok = load_tokenizer(Path(model_dir) / "tokenizer.json")
    stops = tuple(m["stop_ids"])
    if is_mock_model(model_dir):
        from backend.node.serving.engine import MockEngine  # 시험 전용(저장소 안에서만)

        engine = MockEngine(Path(model_dir) / "model.safetensors")
        text = tok.decode(list(input_ids), skip_special_tokens=False)
        out = tok.encode(engine.complete(text), add_special_tokens=False) + [stops[0]]
        return out[:new]
    import torch
    from transformers import AutoModelForCausalLM

    model = AutoModelForCausalLM.from_pretrained(str(model_dir), dtype=torch.float32, local_files_only=True, use_safetensors=True,
                                                 trust_remote_code=False)  # 기본값이지만 명시한다(W4 C-L9)
    model.eval()
    x = torch.tensor([list(input_ids)], dtype=torch.long)
    with torch.no_grad():
        out = model.generate(x, attention_mask=torch.ones_like(x), max_new_tokens=new, do_sample=False, num_beams=1,
                             eos_token_id=list(stops), pad_token_id=stops[0])
    return out[0][len(input_ids):].tolist()


# ---------------------------------------------------------------------------------------------------------------------------
# 하위 명령
# ---------------------------------------------------------------------------------------------------------------------------
def cmd_models(a) -> None:
    models = load_models(a.models)
    if a.key:
        print_json(model_of(models, a.key)[1])
        return
    for k, m in models.items():
        print(f"{k}\t{m['dp_reg_id']}\t{m['model_id']}\tcapacity {m['capacity']}\trevision {m['revision'][:7]}")


def cmd_fetch(a) -> None:
    """고정 리비전으로 세 파일을 받는다(가이드 4-2 수정: 최신 sha 대신 고정 리비전). gated 모델(Gemma 3)은 약관에 동의한 계정의
    로그인 캐시를 쓴다. 토큰 값은 읽어 출력하지 않는다."""
    from huggingface_hub import hf_hub_download

    key, m = model_of(load_models(a.models), a.key)
    dest = Path(a.dest)
    for f in MODEL_FILES:
        hf_hub_download(m["repo"], f, revision=m["revision"], local_dir=str(dest))
    print(f"revision {m['revision']}")
    a.model_dir = str(dest)
    cmd_model(a)


def cmd_model(a) -> None:
    key, m = model_of(load_models(a.models), a.key)
    d = Path(a.model_dir)
    record = Path(a.records) / f"model-sha256-{key}.txt" if a.records else None
    got = check_model_dir(d, m, record)
    digest = sha256_concat([d / "model.safetensors", d / "config.json"])
    lines = [f"{got[n]}  {n}" for n in MODEL_FILES]
    for line in lines:
        print(line)
    print(f"{digest}  setup-model-digest")
    if record is not None:
        record.parent.mkdir(parents=True, exist_ok=True)
        if not record.is_file():
            record.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        (record.parent / f"setup-model-digest-{key}.txt").write_text(digest + "\n", encoding="ascii", newline="\n")


def cmd_agekey(a) -> None:
    ident, pub = agefile.generate_identity()
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists() and not a.force:
        raise Fail(f"이미 있다: {out}")
    if out.exists():
        out.unlink()  # --force: 새 파일로 만든다(아래에서 처음부터 0600)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # 쓰는 순간에도 기본 권한으로 열리지 않게(W4 C-L5)
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as f:
        f.write(f"# created: {iso_now()}\n# public key: {pub}\n{ident}\n")
    os.chmod(out, 0o600)  # umask 와 무관하게
    Path(a.pub).write_text(pub + "\n", encoding="ascii", newline="\n")
    print(f"Public key: {pub}")


def cmd_resultkey(a) -> None:
    from backend.common.signing import SigningKey

    out = Path(a.out)
    if out.exists() and not a.force:
        raise Fail(f"이미 있다: {out}")
    key = SigningKey.generate(RESULT_KID)
    write_json(out, key.to_record(), 0o600)
    write_json(a.ring, [key.verify_key().to_record()])
    print(f"결과 서명 열쇠 {RESULT_KID}: 공개키 {Path(a.ring).name}")


def _identities(path) -> list[str]:
    return [line.strip() for line in Path(path).read_text(encoding="ascii").splitlines() if line.strip().startswith("AGE-SECRET-KEY-")]


def cmd_unpack(a) -> None:
    """inbox 의 묶음 하나: .sha256 대조 → 복호화(전달 개인키) → 서명·수신자·기한 확인 → <out>/<sid>.bundle.json(원문 포함, 작업 공간 안)."""
    src = Path(a.age)
    side = src.with_name(src.name + ".sha256")
    data = src.read_bytes()
    if not side.is_file() or side.read_text(encoding="ascii").split()[0] != sha256_hex(data):
        raise Fail(f"전달 해시가 맞지 않는다: {src.name}", 3)
    try:
        raw = agefile.decrypt(data, _identities(a.identity))
    except agefile.AgeError as exc:
        raise Fail("복호화하지 못했다(이 팀 PC 의 전달 키로 암호화한 묶음이 아니다)", 3) from exc
    env = json.loads(raw.decode("utf-8"))
    b = check_envelope(env, load_ring(a.ring), my_fp(a.pub), allow_expired=a.allow_expired)
    if not src.name.startswith(b["sample_id"] + "."):
        raise Fail("파일 이름과 표본 ID 가 다르다", 3)
    out = Path(a.out) / f"{b['sample_id']}.bundle.json"
    write_json(out, env, 0o640)
    print_json({"sample_id": b["sample_id"], "dp_reg_id": b["dp_reg_id"], "window": b["window"], "prompt_tokens": len(b["input_ids"]),
                "max_new_tokens": b["gen"]["max_new_tokens"], "served_tokens": len(b["output_ids"]), "bundle_sha256": hash_obj(env)})


def cmd_check(a) -> None:
    env = read_json(a.bundle)
    b = check_envelope(env, load_ring(a.ring), my_fp(a.pub), allow_expired=True)
    print_json({"sample_id": b["sample_id"], "dp_reg_id": b["dp_reg_id"], "signature": "ok", "recipient": "ok", "bundle_sha256": hash_obj(env)})


def prep_of(b: dict, tok, m: dict) -> dict:
    """one-shot 인자와 결속·창 확인. 증명 전에 실패를 가려 증명 시간을 아낀다."""
    prompt = oneshot_prompt(b["model_input"], m)
    tokens = dp_encode(tok, prompt)
    new = int(b["gen"]["max_new_tokens"])
    window = len(tokens) + new
    tokens_match = tokens == list(b["input_ids"])
    if not tokens_match:
        status = "bind"  # 토큰 왕복 확인 실패 → A-BND
    elif window != b["window"] or window > int(m["capacity"]) or int(b["capacity"]) != int(m["capacity"]):
        status = "window"  # 창·용량 불일치 → A-VRF(증명하지 않음)
    else:
        status = "ok"
    return {"prompt": prompt, "max_new_tokens": new, "window": window, "prompt_tokens": len(tokens), "tokens_match": tokens_match,
            "capacity": int(m["capacity"]), "status": status}


def cmd_prep(a) -> None:
    env, b = bundle_of(a.bundle)
    key, m = model_of(load_models(a.models), reg=b["dp_reg_id"])
    p = prep_of(b, load_tokenizer(a.tokenizer), m)
    Path(a.prompt_out).write_text(p.pop("prompt"), encoding="utf-8", newline="")
    p["model_key"] = key
    print_json(p)
    if p["status"] != "ok":
        raise SystemExit(6)


def cmd_window(a) -> None:
    if a.bundle:
        env, b = bundle_of(a.bundle)
        key, m = model_of(load_models(a.models), reg=b["dp_reg_id"])
        p = prep_of(b, load_tokenizer(a.tokenizer), m)
        if p["status"] != "ok":
            raise Fail(f"창을 정할 수 없다({p['status']}): 프롬프트 토큰 {p['prompt_tokens']}, 묶음 창 {b['window']}, 용량 {p['capacity']}", 6)
        print(p["window"])
        return
    if a.sample:  # 가이드 판 표본(sNN.json)
        s = read_json(a.sample)
        if "max_new_tokens" not in s:
            raise Fail("sample has no max_new_tokens; the window is prompt tokens + max_new_tokens requested")
        print(len(s["input_ids"]) + s["max_new_tokens"])
        return
    tok = load_tokenizer(a.tokenizer)
    print(len(dp_encode(tok, a.prompt)) + a.new)


def cmd_gen(a) -> None:
    """가이드 판 gen(대리 표본). 프롬프트 파일을 DeepProve 처럼 토큰화해 승인 실수 모델로 생성한다."""
    key, m = model_of(load_models(a.models), a.key)
    with open(a.prompt_file, encoding="utf-8") as f:
        prompt = f.read()
    tok = load_tokenizer(Path(a.model) / "tokenizer.json")
    input_ids = dp_encode(tok, prompt)
    out = float_generate(Path(a.model), m, input_ids, a.new)
    finish = "stop" if out and out[-1] in m["stop_ids"] else "length"
    print_json({"prompt": prompt, "input_ids": input_ids, "output_ids": out, "text": dp_detok(tok)(out), "finish_reason": finish,
                "max_new_tokens": a.new, "source": a.source, "model_key": key})


def cmd_aux(a) -> None:
    """보조 판정(FR-DPC-02, L 모드): 승인 실수 모델로 같은 입력 토큰·같은 max_new_tokens 를 순수 탐욕 생성해 서빙 출력과 같은지."""
    env, b = bundle_of(a.bundle)
    key, m = model_of(load_models(a.models), reg=b["dp_reg_id"])
    out = float_generate(Path(a.model), m, b["input_ids"], int(b["gen"]["max_new_tokens"]))
    settings = {**GREEDY, "stop_ids": list(m["stop_ids"]), "max_new_tokens": int(b["gen"]["max_new_tokens"]), "model_key": key,
                "revision": m["revision"]}
    doc = {"sample_id": b["sample_id"], "equal": out == list(b["output_ids"]), "settings_sha256": hash_obj(settings)}
    write_json(a.out, doc, 0o640)
    print_json(doc)


def cmd_ids(a) -> None:
    s = read_json(a.sample)
    s = s.get("bundle", s)
    if a.count_new:
        print(len(s["output_ids"]))
    else:
        print(",".join(str(t) for t in list(s["input_ids"]) + list(s["output_ids"])))


def _rows(flat, n_rows: int, vocab: int):
    width = len(flat) // n_rows
    return [flat[i * width:i * width + vocab] for i in range(n_rows)]


def _argmax(row) -> int:
    best, at = None, 0
    for i, v in enumerate(row):
        if best is None or v > best:
            best, at = v, i
    return at


def cmd_diag(a) -> None:
    """extract-logits 결과로 위치별 실수·정수 argmax 진단(numpy 없이). 판정은 증명으로 하고 이것은 진단에만 쓴다(FR-DPB-03)."""
    s = read_json(a.sample)
    s = s.get("bundle", s)
    lg = read_json(a.logits)
    seq = list(s["input_ids"]) + list(s["output_ids"])
    n_in, vocab = len(s["input_ids"]), int(lg["vocab_size"])
    ids_map = lg.get("token_ids")  # 모의 extract-logits 만 쓰는 작은 어휘 대응표(실제 도구 출력에는 없다)
    fl = _rows(lg["logits_float"][0], int(lg["seq_len"]), vocab)
    it = _rows(lg["logits_int"][0], int(lg["seq_len_int"]), vocab)

    def tid(i: int) -> int:
        return ids_map[i] if ids_map else i

    first_int = first_float = margin_at = None
    for p in range(n_in - 1, len(seq) - 1):
        target = seq[p + 1]
        if first_float is None and tid(_argmax(fl[p])) != target:
            first_float = p - (n_in - 1)
        if first_int is None and tid(_argmax(it[p])) != target:
            first_int = p - (n_in - 1)
            top2 = sorted(fl[p])[-2:]
            margin_at = float(top2[1] - top2[0])
    print_json({"new_tokens": len(s["output_ids"]), "float_argmax_matches_sample": first_float is None, "first_float_divergence": first_float,
                "int_argmax_matches_sample": first_int is None, "first_int_divergence": first_int,
                "float_top2_margin_at_int_divergence": margin_at,
                "note": "extract-logits calibrates at this sequence length, not at the registered capacity; treat this as a diagnosis "
                        "and decide by the proof (FR-DPB-03)."})


def cmd_head(a) -> None:
    h = read_proof_head(a.proof)
    if not a.full:
        h["tokens"] = f"{len(h['tokens'])} tokens"
    if a.no_text:
        h["prompt"] = f"{len(h['prompt'])} chars"
        h["llm_response"] = None if h["llm_response"] is None else f"{len(h['llm_response'])} chars"
    print_json(h)


def compare_of(b: dict, head: dict, tok, m: dict) -> dict:
    prompt = oneshot_prompt(b["model_input"], m)
    prompt_ok = head["prompt"] == prompt
    tokens_ok = list(head["tokens"]) == list(b["input_ids"])
    equal, first, match_len = compare_text(dp_detok(tok), b["input_ids"], b["output_ids"], head["llm_response"] or "",
                                           b["trailing"], m["stop_ids"])
    code = sample_code(verify_exit=0, prompt_match=prompt_ok and tokens_ok, equal=equal, aux_equal=None)
    return {"prompt_match": prompt_ok, "prompt_tokens_match": tokens_ok, "equal": equal, "first_divergence": first, "match_len": match_len,
            "need_aux": code == "A-UNK", "suggested_code": "aux-check (A-QNT or A-MDL)" if code == "A-UNK" else code, "trust_mode": "L"}


def cmd_compare(a) -> None:
    env, b = bundle_of(a.bundle)
    key, m = model_of(load_models(a.models), reg=b["dp_reg_id"])
    result = {"sample_id": b["sample_id"], **compare_of(b, read_proof_head(a.proof), load_tokenizer(a.tokenizer), m)}
    print_json(result)
    if a.csv:
        new = not os.path.exists(a.csv)
        with open(a.csv, "a", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(result))
            if new:
                w.writeheader()
            w.writerow(result)


def parse_timelog(path) -> dict:
    """/usr/bin/time -v 로그에서 걸린 시간(초)·최대 메모리(MiB)."""
    sec = rss = None
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"sec": None, "peak_rss_mib": None}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Elapsed (wall clock) time"):
            sec = 0.0
            for part in line.rsplit(": ", 1)[-1].strip().split(":"):
                sec = sec * 60 + float(part)
        elif line.startswith("Maximum resident set size (kbytes)"):
            rss = round(int(line.rsplit(":", 1)[-1]) / 1024, 1)
    return {"sec": None if sec is None else round(sec, 3), "peak_rss_mib": rss}


def cmd_timelog(a) -> None:
    print_json(parse_timelog(a.log))


def cmd_result(a) -> None:
    """IF-DP-08 결과 1판을 만들고 AUDIT-RESULT-01 로 서명한다(검증자). 원문·토큰 열은 담지 않는다."""
    from backend.common.signing import SigningKey, sign_object

    env, b = bundle_of(a.bundle)
    prove = read_json(a.prove)
    ver = read_json(a.verify) if a.verify and Path(a.verify).is_file() else None
    aux = read_json(a.aux) if a.aux and Path(a.aux).is_file() else None
    vk_sha = sha256_file(a.vk) if a.vk else None
    status = prove.get("status")
    first = match_len = aux_check = verify_exit = verify_sec = None
    if status == "bind":
        code = "A-BND"
    elif status == "window":
        code = "A-VRF"
    elif status != "ok":
        code = "A-ERR"
    else:
        if ver is None:
            raise Fail(f"검증 기록이 없다: {b['sample_id']}")
        verify_exit, verify_sec = ver["verify_exit"], ver.get("verify_sec")
        prompt_ok = bool(ver.get("prompt_match") and ver.get("prompt_tokens_match"))
        aux_equal = None
        if ver["verify_exit"] == 0 and prompt_ok and not ver.get("equal"):
            if aux is None and not a.no_aux:
                raise Fail(f"보조 판정을 기다린다: {b['sample_id']}", 7)
            if aux is not None:
                aux_equal = bool(aux["equal"])
                aux_check = {"label": "보조", "equal": aux_equal, "settings_sha256": aux["settings_sha256"]}
        code = sample_code(verify_exit=ver["verify_exit"], prompt_match=prompt_ok, equal=bool(ver.get("equal")), aux_equal=aux_equal)
        if verify_exit == 0 and prompt_ok:
            first, match_len = ver.get("first_divergence"), ver.get("match_len")
    peaks = [x for x in (prove.get("peak_rss_mib"), (ver or {}).get("peak_rss_mib")) if x is not None]
    doc = {
        "result_version": "1", "sample_id": b["sample_id"], "request_ref": b["request_ref"], "dp_reg_id": b["dp_reg_id"], "code": code,
        "trust_mode": "L", "aux_check": aux_check, "proof_sha256": prove.get("proof_sha256"), "vk_sha256": vk_sha,
        "verify_exit": verify_exit, "prove_sec": prove.get("prove_sec"), "verify_sec": verify_sec,
        "peak_rss_mib": max(peaks) if peaks else None, "first_divergence": first, "match_len": match_len, "baseline_id": a.baseline_id,
        "bundle_sha256": hash_obj(env), "tool": {"deepprove_commit": deepprove_commit(), "dptools_sha256": self_sha256()},
        "produced_at": iso_now(),
    }
    signed = sign_object(SigningKey.from_record(read_json(a.key)), doc)
    out = Path(a.out_dir) / f"{b['sample_id']}.result.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(json.dumps(signed, ensure_ascii=False).encode("utf-8"))
    os.chmod(out, 0o640)
    print(f"{b['sample_id']} {code}")


def cmd_manifest(a) -> None:
    d = Path(a.dir)
    names = sorted(p.name for p in d.glob("smp-*.result.json"))
    lines = [f"{sha256_file(d / n)}  {n}" for n in names]
    (d / MANIFEST).write_text("".join(line + "\n" for line in lines), encoding="ascii", newline="\n")
    print(f"{len(lines)} results")


def cmd_registry(a) -> None:
    """게이트웨이 등록부 항목(IF-DP-01, config/audit/dp_registry 형식)과 팀 PC 등록 기록. vk 해시는 검증자에게 준 .vk 의 것."""
    key, m = model_of(load_models(a.models), a.key)
    d = Path(a.model_dir)
    got = check_model_dir(d, m, Path(a.records) / f"model-sha256-{key}.txt" if a.records else None)
    vk_sha = sha256_file(a.keys + ".vk")
    entry = dict(m["entry"])
    entry.update({"dp_reg_id": m["dp_reg_id"], "model_id": m["model_id"], "model_hash": got["model.safetensors"], "revision": m["revision"],
                  "capacity": int(m["capacity"]), "stop_ids": list(m["stop_ids"]), "trailing": m["trailing"], "status": a.status,
                  "vk_sha256": vk_sha, "registered_at": iso_now() if a.status == "active" else None, "version": a.version,
                  "baseline": read_json(a.baseline) if a.baseline else None})
    if entry.get("tokenizer") == "hf" and entry.get("tokenizer_sha256") is None:
        entry["tokenizer_sha256"] = got["tokenizer.json"]
    record = {"dp_reg_id": m["dp_reg_id"], "model_key": key, "files": got,
              "setup_model_digest": sha256_concat([d / "model.safetensors", d / "config.json"]), "vk_sha256": vk_sha,
              "pk_sha256": None if a.skip_pk else sha256_file(a.keys + ".pk"),
              "deepprove": {"commit": deepprove_commit(), "pcs": "HyperKZG<Bn254>"}, "capacity": int(m["capacity"]),
              "bit_len": int(m["bit_len"]), "rng_seed_ref": "dpprove:~/dp/keys/rng_seed", "trust_mode": "L", "status": a.status,
              "dptools_sha256": self_sha256(), "at": iso_now()}
    write_json(a.out, entry)
    if a.record:
        write_json(a.record, record)
    print_json({"dp_reg_id": entry["dp_reg_id"], "status": entry["status"], "vk_sha256": vk_sha, "model_hash": entry["model_hash"]})


def cmd_baseline(a) -> None:
    """기준선(FR-DPB-04·05): 결과 파일들(A-OK 와 불일치만 셈)로 n·k, Clopper–Pearson 상한 u, m* 를 낸다."""
    wanted = set(Path(a.samples).read_text(encoding="utf-8").split()) if a.samples else None
    codes, refs = [], []
    for p in sorted(Path(a.results).glob("smp-*.result.json")):
        doc = read_json(p)
        if doc.get("dp_reg_id") != a.reg_id or (wanted is not None and doc["sample_id"] not in wanted):
            continue
        codes.append(doc["code"])
        refs.append(hashlib.sha256(doc["sample_id"].encode()).hexdigest())
    compared = [c for c in codes if c == "A-OK" or c in stats.MISMATCH_CODES]
    n, k = len(compared), sum(1 for c in compared if c == "A-OK")
    if n == 0:
        raise Fail("대조한 표본이 없다")
    rec = stats.baseline_record(baseline_id=a.baseline_id, dp_reg_id=a.reg_id, dataset_version=a.dataset, measured_at=iso_now(),
                                method=a.method, n=n, k=k, window_n=a.window_n, sample_refs=refs)
    if a.out:
        write_json(a.out, rec)
    others = len(codes) - n
    print(f"A-OK {k} / compared {n} / target {a.target}" + (f" (대조 못 한 표본 {others})" if others else ""))
    print(f"u {rec['u']} m* {rec['m_star']} ci95 {rec['ci95']}")


def cmd_perf(a) -> None:
    """실측 기록(run*.log, verify*.log 의 time -v)으로 중앙값과 하루 상한 floor(480 / 중앙값(분) / 3)."""
    d = Path(a.dir)
    prove = [parse_timelog(p) for p in sorted(d.glob("run*.log"))]
    ver = [parse_timelog(p) for p in sorted(d.glob("verify*.log"))]
    ps = [x["sec"] for x in prove if x["sec"] is not None]
    vs = [x["sec"] for x in ver if x["sec"] is not None]
    if not ps:
        raise Fail("증명 시간 기록이 없다")
    med_min = statistics.median(ps) / 60
    cap = max(0, math.floor(480 / med_min / 3)) if med_min > 0 else 0
    rss = max((x["peak_rss_mib"] or 0) for x in prove)
    out = {"prove_median_min": round(med_min, 3), "verify_max_sec": max(vs) if vs else None, "peak_rss_mib": rss, "daily_cap": cap,
           "verify_within_limit": bool(vs) and max(vs) <= a.verify_limit, "runs": len(ps)}
    bench = d / "bench.csv"
    if bench.is_file():
        with bench.open(encoding="utf-8") as f:
            out["bench_rows"] = sum(1 for _ in csv.DictReader(f))
    print_json(out)
    if a.md:
        rows = [f"| 팀 PC 실제 조건 {len(ps)}회 중앙값 | {a.machine} | 용량 {a.capacity} | {out['prove_median_min']}분 | "
                f"{out['verify_max_sec']}초(최대) | {round(rss / 1024, 2)}GiB | - |", "",
                f"하루 표본 상한 = floor(480 ÷ {out['prove_median_min']} ÷ 3) = {cap}"]
        Path(a.md).write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")


def cmd_purge(a) -> None:
    """보관 기한(기본 30일)이 지난 증명 파일을 지우고 해시만 장부에 남긴다(FR-DPL-02)."""
    cutoff = now() - a.days * 86400
    ledger = Path(a.ledger)
    ledger.parent.mkdir(parents=True, exist_ok=True)
    gone = 0
    for d in a.dir:
        for p in sorted(Path(d).glob(a.pattern)):
            if p.is_file() and p.stat().st_mtime <= cutoff:
                with ledger.open("a", encoding="ascii", newline="\n") as f:
                    f.write(f"{iso_now()} {sha256_file(p)} {p.name}\n")
                p.unlink()
                gone += 1
    print(f"지운 증명 파일 {gone}개(장부 {ledger.name})")


def main(argv=None) -> None:
    p = argparse.ArgumentParser(description="팀 PC 사후 표본 감사 도구(dptools 수정판)")
    p.add_argument("--models", help="승인 모델 표(기본: 이 파일 옆 models.json, 또는 DP_MODELS)")
    sub = p.add_subparsers(dest="cmd", required=True)

    def sp(name, fn, help_):
        s = sub.add_parser(name, help=help_)
        s.set_defaults(fn=fn)
        return s

    s = sp("models", cmd_models, "승인 모델 표")
    s.add_argument("--key")
    s = sp("fetch", cmd_fetch, "고정 리비전 내려받기")
    s.add_argument("--key", required=True)
    s.add_argument("--dest", required=True)
    s.add_argument("--records")
    s = sp("model", cmd_model, "모델 파일 해시 대조·기록")
    s.add_argument("--key", required=True)
    s.add_argument("--model-dir", required=True)
    s.add_argument("--records")
    s = sp("agekey", cmd_agekey, "전달용 age 키 쌍")
    s.add_argument("--out", required=True)
    s.add_argument("--pub", required=True)
    s.add_argument("--force", action="store_true")
    s = sp("resultkey", cmd_resultkey, "결과 서명 열쇠")
    s.add_argument("--out", required=True)
    s.add_argument("--ring", required=True)
    s.add_argument("--force", action="store_true")
    s = sp("unpack", cmd_unpack, "묶음 열기")
    s.add_argument("age")
    s.add_argument("--identity", required=True)
    s.add_argument("--pub", required=True)
    s.add_argument("--ring", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--allow-expired", action="store_true")
    s = sp("check", cmd_check, "묶음 다시 확인")
    s.add_argument("bundle")
    s.add_argument("--pub", required=True)
    s.add_argument("--ring", required=True)
    s = sp("prep", cmd_prep, "one-shot 준비")
    s.add_argument("--bundle", required=True)
    s.add_argument("--tokenizer", required=True)
    s.add_argument("--prompt-out", required=True)
    s = sp("window", cmd_window, "창 크기")
    s.add_argument("--bundle")
    s.add_argument("--sample")
    s.add_argument("--tokenizer")
    s.add_argument("--prompt")
    s.add_argument("--new", type=int, default=0)
    s = sp("gen", cmd_gen, "승인 실수 모델 생성")
    s.add_argument("--key", required=True)
    s.add_argument("--model", required=True)
    s.add_argument("--prompt-file", required=True)
    s.add_argument("--new", type=int, required=True)
    s.add_argument("--source", default="float-standin")
    s = sp("aux", cmd_aux, "보조 판정")
    s.add_argument("--bundle", required=True)
    s.add_argument("--model", required=True)
    s.add_argument("--out", required=True)
    s = sp("ids", cmd_ids, "extract-logits 입력")
    s.add_argument("--sample", required=True)
    s.add_argument("--count-new", action="store_true")
    s = sp("diag", cmd_diag, "extract-logits 진단")
    s.add_argument("--sample", required=True)
    s.add_argument("--logits", required=True)
    s = sp("head", cmd_head, "증명 파일 앞부분")
    s.add_argument("proof")
    s.add_argument("--full", action="store_true")
    s.add_argument("--no-text", action="store_true", help="프롬프트·응답 글 대신 글자 수만(캡처용)")
    s = sp("compare", cmd_compare, "대조")
    s.add_argument("--bundle", required=True)
    s.add_argument("--proof", required=True)
    s.add_argument("--tokenizer", required=True)
    s.add_argument("--csv")
    s = sp("timelog", cmd_timelog, "time -v 로그")
    s.add_argument("log")
    s = sp("result", cmd_result, "결과 서명")
    s.add_argument("--bundle", required=True)
    s.add_argument("--prove", required=True)
    s.add_argument("--verify")
    s.add_argument("--aux")
    s.add_argument("--vk")
    s.add_argument("--key", required=True)
    s.add_argument("--out-dir", required=True)
    s.add_argument("--baseline-id")
    s.add_argument("--no-aux", action="store_true", help="보조 판정 없이 닫기(A-UNK)")
    s = sp("manifest", cmd_manifest, "결과 해시 목록")
    s.add_argument("--dir", required=True)
    s = sp("registry", cmd_registry, "등록부 항목")
    s.add_argument("--key", required=True)
    s.add_argument("--model-dir", required=True)
    s.add_argument("--keys", required=True, help="키 이름(.pk·.vk 를 뺀 경로)")
    s.add_argument("--status", default="pending", choices=("pending", "active", "retired"))
    s.add_argument("--version", type=int, default=1)
    s.add_argument("--baseline")
    s.add_argument("--records")
    s.add_argument("--out", required=True)
    s.add_argument("--record")
    s.add_argument("--skip-pk", action="store_true", help=".pk 해시를 건너뜀(수십 초 걸림)")
    s = sp("baseline", cmd_baseline, "기준선 통계")
    s.add_argument("--results", required=True)
    s.add_argument("--reg-id", required=True)
    s.add_argument("--samples", help="기준선 표본 ID 목록 파일")
    s.add_argument("--baseline-id", required=True)
    s.add_argument("--dataset", default="lab-20")
    s.add_argument("--method", default="prove-all-20", choices=("prove-all-20", "extract-logits+5", "standin"))
    s.add_argument("--window-n", type=int, default=20)
    s.add_argument("--target", type=int, default=20)
    s.add_argument("--out")
    s = sp("perf", cmd_perf, "실측 집계")
    s.add_argument("--dir", required=True)
    s.add_argument("--verify-limit", type=float, default=10.0)
    s.add_argument("--capacity", type=int, default=512)
    s.add_argument("--machine", default="16코어·128GB")
    s.add_argument("--md")
    s = sp("purge", cmd_purge, "증명 파일 삭제")
    s.add_argument("--dir", action="append", required=True)
    s.add_argument("--days", type=int, default=30)
    s.add_argument("--pattern", default="*.bin")
    s.add_argument("--ledger", required=True)
    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
