"""모의 DeepProve(시험 전용, testkit). 팀 PC 꾸러미(deploy/teampc)를 이 PC 에서 끝까지 돌리려고 실행 파일 넷과 time -v 를 흉내 낸다.

DeepProve 코드를 쓰지 않고, 추가 환경 구성 가이드에 적힌 인자·출력·오류 문구와 증명 파일 앞부분 배치(DPLLMPF1 + bincode 2 varint:
model_name, prompt, tokens, Some(llm_response))만 따른다. 증명은 하지 않는다: 꼬리에 창·EOS·setup 해시·출력 토큰과 MAC 을 적어
verify 가 그 값만 대조한다. 모델은 config.json 의 model_type 이 n2sf-mock 인 모의 모델(MockEngine 문형)만 받는다.
실행 파일 이름은 저장소의 차단 규칙(.gitignore·.dockerignore·VM 묶음 DP_DENY)에 걸리지 않게 mock_ 으로 시작한다.

  worker setup     --model --model-format --tokenizer --config --max-context N --out BASE   → BASE.pk, BASE.vk
  worker [--tensor-store temporary] one-shot --model ... --prompt P --max-new-tokens N --params BASE → ./llm-proof-<ms>.bin
  cli verify PROOF [--vk VK] --max-context W --ignore-eos false   ·   cli --version
  extract-logits --model DIR --tokens a,b,c   → 표준 출력 JSON(작은 어휘 + token_ids 대응표)
  bench-llm --model NAME --hf REPO --sequence 64,128   → ./bench.csv
  (time -v 흉내는 bin/mock_time, bash)

고장 주입(환경 변수): MOCK_DP_OOM=1(종료 137, Killed), MOCK_DP_OOM_ONCE=<표식 파일>(처음 한 번만 137), MOCK_DP_SLEEP=초,
MOCK_DP_FLIP_AT=i(증명 출력 i 번째 토큰 정수화 뒤집기), MOCK_DP_BAD_WINDOW=1(증명이 창을 1 크게 주장), MOCK_DP_OOM_AT=N(bench 의 N 에서 137).
"""
from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.common import tokenizer as toks  # noqa: E402

VERSION = "2.0.1"
MAGIC = b"DPLLMPF1"
TAIL = b"\n--mock-tail--\n"


def die(message: str, code: int = 1) -> None:
    print(f"Error: {message}", file=sys.stderr)
    sys.exit(code)


def faults() -> None:
    sleep = float(os.environ.get("MOCK_DP_SLEEP") or 0)
    if sleep:
        time.sleep(sleep)
    once = os.environ.get("MOCK_DP_OOM_ONCE")
    if os.environ.get("MOCK_DP_OOM") == "1" or (once and not Path(once).exists()):
        if once:
            Path(once).write_text("oom\n", encoding="ascii")
        print("Killed", file=sys.stderr)
        sys.exit(137)


def opts(argv: list[str]) -> tuple[dict, list[str]]:
    """--key value 와 --flag 를 모은다(다음 값이 -- 로 시작하지 않으면 값)."""
    out, rest, i = {}, [], 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--"):
            if i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                out[a[2:]] = argv[i + 1]
                i += 2
                continue
            out[a[2:]] = True
        else:
            rest.append(a)
        i += 1
    return out, rest


def need(o: dict, key: str) -> str:
    if not isinstance(o.get(key), str):
        die(f"the following required arguments were not provided: --{key}", 2)
    return o[key]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_concat(*paths: str) -> str:
    h = hashlib.sha256()
    for p in paths:
        h.update(Path(p).read_bytes())
    return h.hexdigest()


def seed() -> str:
    value = os.environ.get("RNG_SEED")
    if not value:
        die("RNG_SEED must be set")
    return value


def setup_id(model: str, config: str, capacity: int) -> dict:
    return {"version": VERSION, "pcs": "HyperKZG<Bn254>", "model_digest": file_concat(model, config), "capacity": capacity,
            "bit_len": int(os.environ.get("ZKML_BIT_LEN") or 12), "rng_seed_sha256": sha(seed().encode())}


def setup_sha(setup: dict) -> str:
    return sha(json.dumps(setup, sort_keys=True).encode())


def mac(setup_hash: str, data: bytes) -> str:
    return hmac.new(setup_hash.encode(), data, hashlib.sha256).hexdigest()


def varint(n: int) -> bytes:
    if n < 251:
        return bytes([n])
    if n < 1 << 16:
        return b"\xfb" + n.to_bytes(2, "little")
    if n < 1 << 32:
        return b"\xfc" + n.to_bytes(4, "little")
    return b"\xfd" + n.to_bytes(8, "little")


def bstr(s: str) -> bytes:
    raw = s.encode("utf-8")
    return varint(len(raw)) + raw


def rust_debug(s: str) -> str:
    out = ['"']
    for ch in s:
        out.append({'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(ch, ch))
    out.append('"')
    return "".join(out)


def mock_engine(model: str, config: str):
    cfg = json.loads(Path(config).read_text(encoding="utf-8"))
    if cfg.get("model_type") != "n2sf-mock":
        die("the mock prover only serves n2sf-mock models (testkit)", 2)
    from backend.node.serving.engine import MockEngine

    return MockEngine(Path(model)), cfg


# -------------------------------------------------------------------------------------------------------------------------------
def worker(argv: list[str]) -> None:
    o, rest = opts(argv)
    if not rest:
        die("a subcommand is required: setup | one-shot", 2)
    faults()
    if rest[0] == "setup":
        base = need(o, "out")
        need(o, "tokenizer")
        setup = setup_id(need(o, "model"), need(o, "config"), int(need(o, "max-context")))
        h = setup_sha(setup)
        Path(base + ".pk").write_text(json.dumps({"mock": "proving-key", "setup": setup}), encoding="utf-8")
        Path(base + ".vk").write_text(json.dumps({"mock": "verifying-key", "setup_sha256": h, "setup": setup}), encoding="utf-8")
        print(f"INFO deep_prove_worker::setup: setup id {h[:16]}")
        print(f"Wrote proving key to {base}.pk and verifying key to {base}.vk")
        return
    if rest[0] != "one-shot":
        die(f"unrecognized subcommand '{rest[0]}'", 2)
    model, config, tokp = need(o, "model"), need(o, "config"), need(o, "tokenizer")
    prompt, new = need(o, "prompt"), int(need(o, "max-new-tokens"))
    params = need(o, "params")
    try:
        pk = json.loads(Path(params + ".pk").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        die(f"could not read proving parameters at {params}.pk")
    run = setup_id(model, config, int(pk["setup"]["capacity"]))
    for field in ("version", "model_digest", "bit_len", "rng_seed_sha256"):
        if run[field] != pk["setup"][field]:
            die(f"these proving parameters cannot serve this run: {field} differs from the setup")
    tok = toks.load_file(Path(tokp))
    tokens = tok.encode(prompt, add_special_tokens=True)
    window = len(tokens) + new
    if window > run["capacity"]:
        die(f"these proving parameters cannot serve this run: context window {window} exceeds the setup capacity {run['capacity']}")
    engine, cfg = mock_engine(model, config)
    eos = tok.tok.eos_token_id
    out = tok.encode(engine.complete(tok.decode(tokens, skip_special_tokens=False)), add_special_tokens=False)
    if engine.flavor == "gemma3":  # DeepProve 는 <end_of_turn>(106)에서 멈추지 않고 eos 까지 이어 쓴다
        out = out + [106] + tok.encode("\n", add_special_tokens=False) + [eos]
    else:
        out = out + [eos]
    out = out[:new]
    flip = os.environ.get("MOCK_DP_FLIP_AT")
    if flip is not None and int(flip) < len(out) and out[int(flip)] >= toks.TOY_BASE:
        out[int(flip)] += 1
    text = tok.decode(tokens + out, skip_special_tokens=True)
    response = text[1:] if text.startswith(" ") else text
    claimed = window + (1 if os.environ.get("MOCK_DP_BAD_WINDOW") == "1" else 0)
    name = cfg.get("name") or Path(model).parent.name
    body = MAGIC + bstr(name) + bstr(prompt) + varint(len(tokens)) + b"".join(varint(t) for t in tokens) + b"\x01" + bstr(response)
    h = setup_sha(pk["setup"])
    tail = json.dumps({"max_context": claimed, "ignore_eos": False, "setup_sha256": h, "output_ids": out}).encode()
    path = Path.cwd() / f"llm-proof-{int(time.time() * 1000)}.bin"
    path.write_bytes(body + TAIL + tail + b"\n" + mac(h, body + tail).encode())
    print(f"INFO deep_prove_worker::immediate: proving {len(tokens)} prompt tokens, {len(out)} generated, window {window}")
    print(f"Successfully generated LLM proof at {path}")
    print("The proof does not carry a verifying key; verify it with --vk <path to the registered .vk>")


def parse_proof(path: str) -> tuple[dict, dict, bytes, bytes, str]:
    raw = Path(path).read_bytes()
    if not raw.startswith(MAGIC) or TAIL not in raw:
        die("not a one-shot proof file")
    body, rest = raw.split(TAIL, 1)
    tail, tag = rest.rsplit(b"\n", 1)
    sys.path.insert(0, str(ROOT / "deploy" / "teampc"))
    from dptools import read_proof_head  # 증명 파일 앞부분 읽기는 꾸러미와 같은 규칙

    return read_proof_head(path), json.loads(tail), body, tail, tag.decode()


def cli(argv: list[str]) -> None:
    o, rest = opts(argv)
    if o.get("version"):
        print(f"deep-prove-cli {VERSION}")
        return
    if not rest or rest[0] != "verify" or len(rest) < 2:
        die("usage: deep-prove-cli verify <PROOF> --vk <VK> --max-context <N> --ignore-eos <BOOL>", 2)
    faults()
    head, tail, body, tail_raw, tag = parse_proof(rest[1])
    if not isinstance(o.get("vk"), str):
        die("this proof does not carry a verifying key; pass the registered one with --vk")
    vk = json.loads(Path(o["vk"]).read_text(encoding="utf-8"))
    if vk.get("setup_sha256") != tail["setup_sha256"]:
        die("the verifying key does not belong to the setup this proof was produced under")
    want = int(need(o, "max-context"))
    if tail["max_context"] != want:
        die(f"proof claims a context window of {tail['max_context']}, but {want} was required")
    ignore = str(o.get("ignore-eos", "false")).lower() == "true"
    if tail["ignore_eos"] != ignore:
        die(f"proof claims ignore_eos = {str(tail['ignore_eos']).lower()}, but {str(ignore).lower()} was required")
    print(f"INFO deep_prove_cli::verify: verifying LLM proof for model {head['model_name']} with prompt {rust_debug(head['prompt'])}")
    if not hmac.compare_digest(mac(tail["setup_sha256"], body + tail_raw), tag):
        die("proof verification failed: commitment opening does not match")
    print("Proof verified successfully")


def extract_logits(argv: list[str]) -> None:
    o, _ = opts(argv)
    need(o, "model")
    faults()
    seq = [int(x) for x in need(o, "tokens").split(",") if x.strip()]
    if len(seq) < 10:
        print(f"thread 'main' panicked at zkml/src/bin/extract_logits.rs: range end index 10 out of range for slice of length {len(seq)}",
              file=sys.stderr)
        sys.exit(101)
    print(f"first tokens: {seq[:10]}", file=sys.stderr)
    ids = sorted(set(seq)) + [max(seq) + 1]
    flip = os.environ.get("MOCK_DP_FLIP_AT")
    n_in = int(o.get("prompt-len") or 0)

    def rows(int_path: bool) -> list[float]:
        flat: list[float] = []
        for p in range(len(seq)):
            target = seq[p + 1] if p + 1 < len(seq) else seq[p]
            if int_path and flip is not None and n_in and p == n_in - 1 + int(flip):
                target = ids[-1]
            flat.extend(1.0 if t == target else (0.95 if t == ids[-1] else 0.0) for t in ids)
        return flat

    print(json.dumps({"logits_float": [rows(False)], "logits_int": [rows(True)], "seq_len": len(seq), "seq_len_int": len(seq),
                      "vocab_size": len(ids), "token_ids": ids}))


def bench_llm(argv: list[str]) -> None:
    o, _ = opts(argv)
    need(o, "model")
    seqs = [int(x) for x in need(o, "sequence").split(",")]
    oom_at = os.environ.get("MOCK_DP_OOM_AT")
    cols = ["quantization_time", "context_generation_time", "max_context", "inference_time", "prove_full", "proof_size",
            "prove_full_memory_peak", "token/sec"]
    with open("bench.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for n in seqs:
            if oom_at and int(oom_at) == n:
                f.flush()
                print("Killed", file=sys.stderr)
                sys.exit(137)
            w.writerow([12 * n, 30 * n, n, 4 * n, 900 * n, 21000 * n, 150 * n, round(1000 / (900 * n / 1000), 3)])
    print(f"INFO bench_llm: wrote {len(seqs)} rows to bench.csv")


def main() -> None:
    tool, argv = sys.argv[1], sys.argv[2:]
    {"worker": worker, "cli": cli, "extract-logits": extract_logits, "bench-llm": bench_llm}[tool](argv)


if __name__ == "__main__":
    main()
