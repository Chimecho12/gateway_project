"""팀 PC 꾸러미(deploy/teampc) 시험. 모의 DeepProve(testkit/audit/mock_deepprove)로 꾸러미 스크립트 전체를 이 PC 에서 끝까지 돌린다.

시험 세계(core 파이프라인 + 감사)가 실제 묶음(age 암호문, AUDIT-EXPORT-01 서명)을 내면, 꾸러미가 열쇠 만들기 → 등록(setup·자기 일치·거부
두 가지·등록부 항목) → gw 등록(결과 서명 공개키·age 수신자·등록부 vk) → 한 바퀴(받기·증명·검증·보조 판정·결과 서명·내보내기)를 돌리고,
gw 가 결과를 받아 판정 기록에 첨부한다. GPT-2 형과 Gemma 3 형 각각. 계정 분리는 흉내 내지 않는다(DP_SINGLE=1, 팀 PC 전용).
bash 가 없으면 건너뛴다(Windows 는 Git Bash).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from backend.audit import agefile
from backend.audit.bundle import recipient_fps
from backend.common import tokenizer as toks
from backend.common.canonical import canonical_json
from backend.common.schema import errors as schema_errors
from backend.common.signing import KeyRing, SigningKey
from backend.node.serving.engine import PINS
from testkit.audit.harness import GEMMA, GPT2, MARK, ROOT, AuditLab

KIT = ROOT / "deploy" / "teampc"
MOCK = ROOT / "testkit" / "audit" / "mock_deepprove" / "bin"
sys.path.insert(0, str(KIT))
import dptools  # noqa: E402


def _git_bash() -> str | None:
    if os.name != "nt":
        return shutil.which("bash")
    git = shutil.which("git")
    if git:
        for parent in Path(git).resolve().parents:
            bash = parent / "bin" / "bash.exe"
            if bash.is_file() and ((parent / "git-bash.exe").is_file() or (parent / "usr" / "bin").is_dir()):
                return str(bash)
    return None


BASH = _git_bash()
needs_bash = pytest.mark.skipif(BASH is None, reason="Git Bash 또는 Bash 필요")


def p(path: Path) -> str:
    return str(path).replace("\\", "/")


# -------------------------------------------------------------------------------------------------------------------------------
# 승인 모델 표와 게이트웨이 등록부·노드 고정값
# -------------------------------------------------------------------------------------------------------------------------------
def test_kit_models_match_gateway_registry_and_node_pins():
    models = json.loads((KIT / "models.json").read_text(encoding="utf-8"))["models"]
    assert set(models) == {"gpt2", "gemma3"}
    for key, m in models.items():
        reg = json.loads((ROOT / "config" / "audit" / "dp_registry" / f"{m['dp_reg_id']}.json").read_text(encoding="utf-8"))
        pin = PINS[key]
        assert (m["model_id"], m["revision"], m["files"]["model.safetensors"], m["repo"]) == (pin.id, pin.revision, pin.weights_sha256, pin.repo_id)
        assert (reg["model_id"], reg["revision"], reg["model_hash"]) == (m["model_id"], m["revision"], m["files"]["model.safetensors"])
        assert (reg["capacity"], reg["stop_ids"], reg["trailing"]) == (m["capacity"], m["stop_ids"], m["trailing"])
        assert {k: reg[k] for k in m["entry"]} == m["entry"]
        assert m["bit_len"] == 12 and m["gated"] == pin.gated
    assert models["gpt2"]["files"]["tokenizer.json"] == json.loads(
        (ROOT / "config" / "audit" / "dp_registry" / "dp-gpt2.json").read_text(encoding="utf-8"))["tokenizer_sha256"]
    assert models["gemma3"]["strip_prefix"] == "<bos>" and models["gpt2"]["strip_prefix"] == ""


def test_mock_binary_names_stay_outside_the_deny_rules():
    """모의 실행 파일 이름이 실제 DeepProve 차단 규칙(VM 묶음 DP_DENY)에 걸리지 않고, 그 규칙은 실제 이름·키·증명 파일을 막는다."""
    from lab.tools.vm_bundle import DP_DENY

    names = sorted(x.name for x in MOCK.iterdir())
    assert names == ["mock_bench_llm", "mock_dp_cli", "mock_dp_worker", "mock_extract_logits", "mock_time"]
    deny = re.compile(DP_DENY) if isinstance(DP_DENY, str) else DP_DENY
    assert not any(deny.search(f"testkit/audit/mock_deepprove/bin/{n}") for n in names)
    assert deny.search("x/deep-prove-worker") and deny.search("x/llm-proof-1.bin") and deny.search("keys/dp-gpt2.vk")


# -------------------------------------------------------------------------------------------------------------------------------
# 창 크기 수정(Gemma 3 의 BOS)과 토큰 단위 대조
# -------------------------------------------------------------------------------------------------------------------------------
def _toy(flavor: str, bos: int | None):
    base = toks.toy_for(flavor)
    return toks.Adapter(toks.ToyTokenizer(base.specials, base.eos_token_id, bos))


def test_window_fix_strips_gemma_bos_so_deepprove_tokens_equal_bundle_input_ids():
    models = dptools.load_models(KIT / "models.json")
    tok = _toy("gemma3", 2)  # DeepProve 토크나이저는 BOS(2)를 붙인다
    model_input = "<bos><start_of_turn>user\n요약<end_of_turn>\n<start_of_turn>model\n"
    input_ids = _toy("gemma3", None).encode(model_input, add_special_tokens=False)  # 노드: <bos> 글자가 2 하나
    b = {"model_input": model_input, "input_ids": input_ids, "gen": {"max_new_tokens": 64}, "window": len(input_ids) + 64, "capacity": 256}
    got = dptools.prep_of(b, tok, models["gemma3"])
    assert got["status"] == "ok" and got["tokens_match"] and got["window"] == len(input_ids) + 64
    assert got["prompt"] == model_input[len("<bos>"):]
    # 가이드 판처럼 모델 입력을 그대로 넘기면 BOS 가 두 번 들어가 창이 1 커지고 입력 토큰이 어긋난다
    assert len(tok.encode(model_input, add_special_tokens=True)) == len(input_ids) + 1
    assert dptools.prep_of(b, tok, {**models["gemma3"], "strip_prefix": ""})["status"] == "bind"
    # 창이 묶음과 다르거나 용량을 넘으면 증명하지 않는다(A-VRF)
    assert dptools.prep_of({**b, "window": b["window"] + 1}, tok, models["gemma3"])["status"] == "window"
    assert dptools.prep_of({**b, "gen": {"max_new_tokens": 256}, "window": len(input_ids) + 256}, tok, models["gemma3"])["status"] == "window"
    # GPT-2 는 BOS 를 붙이지 않는다: 모델 입력 그대로
    g = _toy("gpt2", None)
    text = "User: 질문\nAssistant:"
    gb = {"model_input": text, "input_ids": g.encode(text, False), "gen": {"max_new_tokens": 128}, "window": len(text) + 128, "capacity": 512}
    assert dptools.prep_of(gb, g, models["gpt2"])["status"] == "ok"


def test_token_compare_on_llm_response_rules():
    from backend.audit.classify import compare_text

    tok = _toy("gemma3", 2)
    detok = dptools.dp_detok(tok)
    ins = tok.encode("<start_of_turn>user\nhi<end_of_turn>\n<start_of_turn>model\n", True)
    served = tok.encode("abc", False) + [106]
    proven_more = detok(ins + served + tok.encode("\n", False) + [1])  # DeepProve 는 106 뒤로 이어 쓴다
    assert compare_text(detok, ins, served, proven_more, "gemma", (106, 1)) == (True, None, len(served))
    assert compare_text(detok, ins, served, proven_more, "none", (106, 1))[0] is False
    flipped = detok(ins + tok.encode("abd", False) + [106])
    assert compare_text(detok, ins, served, flipped, "gemma", (106, 1)) == (False, 2, 2)
    g = _toy("gpt2", None)
    gd = dptools.dp_detok(g)
    gi, gs = g.encode("Q:", False), g.encode("xyz", False) + [50256]
    assert compare_text(gd, gi, gs, gd(gi + gs), "none", (50256,)) == (True, None, 4)
    # GPT-2 서빙이 EOS 에서 멈췄는데 증명 쪽이 더 이어지면 EOS 자리가 첫 불일치(보조 판정으로)
    assert compare_text(gd, gi, gs, gd(gi) + "xyzmore", "none", (50256,)) == (False, 3, 3)


def test_result_codes_without_bash(tmp_path):
    """결과 서명과 코드: bind → A-BND, window → A-VRF, oom → A-ERR, 불일치 + 보조 같음/다름 → A-QNT/A-MDL, 보조 없음 → 대기."""
    key = SigningKey.generate("AUDIT-RESULT-01")
    (tmp_path / "k.json").write_text(json.dumps(key.to_record()), encoding="utf-8")
    env = {"bundle": {"sample_id": "smp-20261212-0001", "request_ref": "a" * 64, "dp_reg_id": "dp-gpt2"}, "sig": {"key_id": "x", "value": "y"}}
    (tmp_path / "b.json").write_text(json.dumps(env), encoding="utf-8")

    def run(prove: dict, verify: dict | None = None, aux: dict | None = None, no_aux: bool = False) -> str:
        (tmp_path / "p.json").write_text(json.dumps(prove), encoding="utf-8")
        args = ["result", "--bundle", str(tmp_path / "b.json"), "--prove", str(tmp_path / "p.json"), "--key", str(tmp_path / "k.json"),
                "--out-dir", str(tmp_path / "r")]
        for name, doc in (("verify", verify), ("aux", aux)):
            if doc is not None:
                (tmp_path / f"{name}.json").write_text(json.dumps(doc), encoding="utf-8")
                args += [f"--{name}", str(tmp_path / f"{name}.json")]
        dptools.main(args + (["--no-aux"] if no_aux else []))
        doc = json.loads((tmp_path / "r" / "smp-20261212-0001.result.json").read_text(encoding="utf-8"))
        assert schema_errors("audit_result", {k: v for k, v in doc.items() if k != "sig"}) == []
        return doc["code"]

    base = {"status": "ok", "prove_sec": 1.0, "peak_rss_mib": 10.0, "proof_sha256": "b" * 64}
    match = {"verify_exit": 0, "verify_sec": 0.2, "prompt_match": True, "prompt_tokens_match": True, "equal": True,
             "first_divergence": None, "match_len": 5}
    miss = {**match, "equal": False, "first_divergence": 2, "match_len": 2}
    assert run({"status": "bind"}) == "A-BND"
    assert run({"status": "window"}) == "A-VRF"
    assert run({"status": "oom", "attempts": 2}) == "A-ERR"
    assert run(base, match) == "A-OK"
    assert run(base, {**match, "verify_exit": 1}) == "A-VRF"
    assert run(base, {**match, "prompt_match": False}) == "A-VRF"
    assert run(base, miss, {"equal": True, "settings_sha256": "c" * 64}) == "A-QNT"
    assert run(base, miss, {"equal": False, "settings_sha256": "c" * 64}) == "A-MDL"
    assert run(base, miss, no_aux=True) == "A-UNK"
    with pytest.raises(SystemExit) as e:
        run(base, miss)
    assert e.value.code == 7  # 보조 판정을 기다린다


def test_envelope_checks_signature_recipient_and_expiry(monkeypatch):
    export = SigningKey.generate("AUDIT-EXPORT-01")
    _, mine = agefile.generate_identity()
    _, other = agefile.generate_identity()
    ring = KeyRing([export.verify_key()])
    fp = recipient_fps([mine])[0]
    b = {"bundle_version": "1", "sample_id": "smp-20261212-0002", "recipient_fps": [fp], "expires_at": "2027-01-01T00:00:00+09:00"}
    env = {"bundle": b, "sig": {"key_id": export.key_id, "value": export.sign(canonical_json(b))}}
    monkeypatch.setenv("DP_NOW", "1800000000")
    assert dptools.check_envelope(env, ring, fp, allow_expired=True)["sample_id"] == b["sample_id"]
    with pytest.raises(SystemExit):
        dptools.check_envelope(env, ring, fp)  # 기한 지남(DP_NOW 가 기한 뒤)
    with pytest.raises(SystemExit):
        dptools.check_envelope(env, ring, recipient_fps([other])[0], allow_expired=True)  # 다른 팀 PC 앞
    with pytest.raises(SystemExit):
        dptools.check_envelope({**env, "bundle": {**b, "sample_id": "smp-20261212-0003"}}, ring, fp, allow_expired=True)  # 서명 깨짐


# -------------------------------------------------------------------------------------------------------------------------------
# 꾸러미 스크립트 전체(모의 바이너리)
# -------------------------------------------------------------------------------------------------------------------------------
class Kit:
    """임시 폴더의 팀 PC 흉내: 작업 공간·두 계정의 dp 폴더·전달 폴더·모의 모델 폴더. 꾸러미 스크립트를 bash 로 부른다."""

    def __init__(self, tmp: Path, lab: AuditLab) -> None:
        self.tmp, self.lab = tmp, lab
        self.plain, self.prover, self.verifier, self.xfer = tmp / "plain", tmp / "dpprove", tmp / "dpverify", tmp / "xfer"
        self.prover.mkdir(parents=True)
        self.commit = tmp / "BUILD-COMMIT.txt"
        self.commit.write_text("cc1e8e5a46b66070d9214bad9831f90645e36a4c\n", encoding="ascii")
        models = json.loads((KIT / "models.json").read_text(encoding="utf-8"))
        for key, weights, flavor, reg, bos in (("gpt2", GPT2, "gpt2", "dp-mock-gpt2", None), ("gemma3", GEMMA, "gemma3", "dp-mock-gemma3", 2)):
            d = self.prover / "models" / f"mock-{key}"
            d.mkdir(parents=True)
            shutil.copyfile(weights, d / "model.safetensors")
            (d / "config.json").write_text(json.dumps({"model_type": "n2sf-mock", "name": f"mock-{key}"}), encoding="utf-8")
            (d / "tokenizer.json").write_text(json.dumps({"n2sf_toy": flavor, "add_bos": bos}), encoding="utf-8")
            m = models["models"][key]
            m.update({"dp_reg_id": reg, "model_id": f"mock-{key}", "dir": f"mock-{key}", "files": dptools.model_hashes(d),
                      "entry": {**m["entry"], "tokenizer": f"toy-{flavor}", "tokenizer_sha256": None}})
        self.models = tmp / "models.json"
        self.models.write_text(json.dumps(models, ensure_ascii=False), encoding="utf-8")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("MOCK_DP_", "DP_"))}
        self.env.update({"DP_SINGLE": "1", "DP_PLAIN": p(self.plain), "DP_PROVER": p(self.prover), "DP_VERIFIER": p(self.verifier),
                         "DP_XFER": p(self.xfer), "DP_MODELS": p(self.models), "DP_PY": p(Path(sys.executable)), "MOCK_DP_PY": p(Path(sys.executable)),
                         "DP_WORKER_BIN": p(MOCK / "mock_dp_worker"), "DP_CLI_BIN": p(MOCK / "mock_dp_cli"),
                         "DP_EXTRACT_BIN": p(MOCK / "mock_extract_logits"), "DP_BENCH_BIN": p(MOCK / "mock_bench_llm"),
                         "DP_TIME": f"{p(MOCK / 'mock_time')} -v", "DP_COMMIT_FILE": p(self.commit), "DP_RECORDS": p(tmp / "records"),
                         "DP_NOW": str(lab.world.clock[0]), "PYTHONIOENCODING": "utf-8", "MSYS_NO_PATHCONV": "1"})

    def sh(self, script: str, *args: str, ok: bool = True, **extra: str) -> str:
        r = subprocess.run([BASH, p(KIT / script), *args], env={**self.env, **extra}, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=600)
        out = r.stdout + r.stderr
        if ok:
            assert r.returncode == 0, f"{script} {args} exit={r.returncode}\n{out}"
        return out

    def install(self) -> None:
        self.sh("dp_install.sh")
        self.sh("dp_keys.sh", "prover")
        self.sh("dp_keys.sh", "verifier")
        self.sh("dp_keys.sh", "export")
        ring = self.tmp / "dp_export.json"
        ring.write_text(json.dumps([self.lab.export_key.verify_key().to_record()]), encoding="utf-8")
        self.sh("dp_keys.sh", "import-ring", p(ring))

    def gw_register(self, key: str) -> dict:
        """발표 PC 쪽 등록 흉내(n2sf.ps1 audit register 와 같은 내용): 결과 서명 공개키·age 수신자·등록부 항목을 core 상태에 둔다."""
        out = self.xfer / "from-teampc"
        state = self.lab.state
        (state / "rings").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(out / "dp_result_ring.json", state / "rings" / "dp_result.json")
        (state / "audit").mkdir(parents=True, exist_ok=True)
        (state / "audit" / agefile.RECIPIENTS_FILE).write_text("# 팀 PC\n" + (out / "xfer.pub").read_text(encoding="ascii"), encoding="utf-8")
        entry = json.loads((out / f"dp_registry-{key}.json").read_text(encoding="utf-8"))
        assert schema_errors("dp_registry", entry) == []
        (Path(self.lab.env["N2SF_DP_REGISTRY_DIR"]) / f"{entry['dp_reg_id']}.json").write_text(json.dumps(entry), encoding="utf-8")
        self.lab.service = self.lab.build_service()
        return entry

    def pull(self) -> list[str]:
        """n2sf.ps1 audit pull 흉내: gw outbox 의 묶음을 전달 폴더 to-teampc 로."""
        dst = self.xfer / "to-teampc"
        dst.mkdir(parents=True, exist_ok=True)
        sids = []
        for f in sorted(self.lab.outbox.glob("smp-*.bundle.age*")):
            shutil.copyfile(f, dst / f.name)
            if f.name.endswith(".age"):
                sids.append(f.name.split(".")[0])
        return sids

    def push(self) -> dict:
        """n2sf.ps1 audit push 흉내: from-teampc 의 결과와 해시 목록을 gw inbox 로, 그다음 core 주기 작업."""
        src = self.xfer / "from-teampc"
        for f in sorted(src.glob("smp-*.result.json")) + [src / "xfer-manifest.sha256"]:
            shutil.copyfile(f, self.lab.inbox / f.name)
            f.unlink()
        return self.lab.service.tick()


@pytest.fixture()
def lab(tmp_path):
    cfg = json.loads((ROOT / "config" / "audit" / "audit.json").read_text(encoding="utf-8"))
    cfg["daily_cap"] = 50  # 한 시험에서 여러 바퀴를 돈다(기본 하루 상한 5)
    return AuditLab(tmp_path / "gw", register_teampc=False, config=cfg)


@needs_bash
def test_teampc_kit_gpt2_end_to_end(tmp_path, lab):
    kit = Kit(tmp_path / "teampc", lab)
    kit.install()
    out = kit.sh("dp_check.sh", "env")
    assert "[건너뜀] 계정 분리 네 줄" in out
    out = kit.sh("dp_check.sh", "build")
    assert "[통과] 실행 파일: 4개" in out and "[통과] BUILD-COMMIT: cc1e8e5a46b6" in out and "deep-prove-cli 2.0.1" in out
    # 등록: setup → 자기 일치 증명·검증 → 거부 두 가지 → 등록부 항목(status active)
    out = kit.sh("dp_register.sh", "gpt2")
    assert "Wrote proving key to" in out and "Proof verified successfully" in out
    assert "거부: 창 +1 → Error: proof claims a context window of" in out and "거부: 키 없음 → Error: this proof does not carry a verifying key" in out
    entry = kit.gw_register("gpt2")
    vk = kit.verifier / "keys" / "dp-mock-gpt2.vk"
    assert entry["status"] == "active" and entry["vk_sha256"] == dptools.sha256_file(vk) and entry["model_id"] == "mock-gpt2"
    assert not (kit.verifier / "keys" / "dp-mock-gpt2.pk").exists() and not (kit.verifier / "keys" / "rng_seed").exists()
    # 바퀴 1: 정직 → A-OK, 은밀 바꿔치기 → A-MDL(보조 판정 다름)
    outs = {"ok": lab.run("sess-kit-0001"), "mdl": lab.run("sess-kit-0002", mode="model_swap_signed")}
    for o in outs.values():
        assert o.action == "PASS" and lab.sample(o)
    assert len(kit.pull()) == 2
    out = kit.sh("dp_round.sh")
    assert "받은 묶음 2개" in out and "보조 판정 요청" in out and "결과 2개와 해시 목록" in out and ": OK" in out
    tick = kit.push()
    assert tick["attached"] == 2 and tick["rejected"] == 0, out
    assert {k: lab.audit_of(o)["code"] for k, o in outs.items()} == {"ok": "A-OK", "mdl": "A-MDL"}
    a = lab.audit_of(outs["ok"])
    assert a["vk_sha256"] == entry["vk_sha256"] and a["verify_exit"] == 0 and a["prove_sec"] is not None
    assert lab.audit_of(outs["mdl"])["first_divergence"] is not None and lab.audit_of(outs["mdl"])["aux_check"]["equal"] is False
    assert lab.service.proposals_view()[0]["proposal"] == "suspend_destination"
    # 내보낸 표본의 평문은 지우고 증명 파일은 남긴다(30일)
    assert not list((kit.plain / "prover" / "work").glob("smp-*")) and not list((kit.plain / "handoff").glob("*.bundle.json"))
    assert len(list((kit.plain / "handoff").glob("smp-*.bin"))) == 2
    # 바퀴 2: 정수화 뒤집기 → A-QNT, 바퀴 3: 증명이 창을 다르게 주장 → A-VRF, 바퀴 4: 메모리 부족 두 번 → A-ERR(재시도 1회)
    for name, extra, code in (("qnt", {"MOCK_DP_FLIP_AT": "2"}, "A-QNT"), ("vrf", {"MOCK_DP_BAD_WINDOW": "1"}, "A-VRF"),
                              ("err", {"MOCK_DP_OOM": "1"}, "A-ERR")):
        o = lab.run(f"sess-kit-{name}")
        assert lab.sample(o)
        kit.pull()
        out = kit.sh("dp_round.sh", **extra)
        assert kit.push()["attached"] == 1, out
        assert lab.audit_of(o)["code"] == code, out
        if code == "A-ERR":
            assert "시도 2" in out and "증명 안 됨: oom" in out
    # 메모리 부족 한 번 뒤 다시 시도해 성공하면 A-OK
    o = lab.run("sess-kit-retry")
    assert lab.sample(o)
    kit.pull()
    out = kit.sh("dp_round.sh", MOCK_DP_OOM_ONCE=p(tmp_path / "oom-once"))
    kit.push()
    assert lab.audit_of(o)["code"] == "A-OK" and "시도 1" in out
    # 다른 RNG_SEED 로 만든 .vk 로 바꾸면 꾸러미가 검증 전에 거부한다(DP-02): 결과를 만들지 않는다
    o = lab.run("sess-kit-vk")
    assert lab.sample(o)
    kit.pull()
    good = vk.read_bytes()
    vk.write_text(json.dumps({"mock": "verifying-key", "setup_sha256": "0" * 64}), encoding="utf-8")
    out = kit.sh("dp_round.sh")
    assert "검증 키 해시가 등록 vk 해시와 다르다" in out and kit.push()["attached"] == 0
    vk.write_bytes(good)
    for step in ("verify", "result", "outtake"):
        kit.sh("dp_round.sh", step)
    assert kit.push()["attached"] == 1 and lab.audit_of(o)["code"] == "A-OK"
    # 기준선: 정직 표본(바퀴 1 정직·바퀴 2·재시도·vk 복구) → n·k·u·m*, 등록부 항목에 넣어 gw 에 다시 등록
    ids = tmp_path / "baseline-ids.txt"
    ids.write_text("\n".join(r["sample_id"] for r in lab.world.store.audit_rows() if r.get("code") in ("A-OK", "A-QNT")), encoding="utf-8")
    out = kit.sh("dp_baseline.sh", "gpt2", p(ids))
    assert "A-OK 3 / compared 4 / target 20" in out
    entry = kit.gw_register("gpt2")
    assert (entry["baseline"]["n"], entry["baseline"]["k"], entry["baseline"]["method"]) == (4, 3, "prove-all-20")
    # 성능 실측(모의): bench.csv, 3회 증명·검증, 하루 상한
    out = kit.sh("dp_perf.sh", "gpt2", "--sequence", "64,128")
    assert "bench-llm exit=0, bench.csv 2행" in out and '"daily_cap"' in out and "verify3 exit=0" in out
    # 증명 파일 보관 기한: 0일이면 모두 지우고 해시만 장부에
    kit.sh("dp_purge.sh", "--days", "0")
    ledger = (kit.prover / "records" / "purge-ledger.txt").read_text(encoding="ascii").splitlines()
    assert not list((kit.plain / "handoff").glob("*.bin")) and len(ledger) >= 6 and all(len(x.split()[1]) == 64 for x in ledger)
    # 결과·기록 어디에도 원문 표지·비밀 열쇠가 없다
    seed = (kit.prover / "keys" / "rng_seed").read_text().strip()
    for f in list((kit.plain / "results").glob("*")) + list((kit.prover / "records").rglob("*")) + list((kit.verifier / "records").rglob("*")):
        if f.is_file():
            text = f.read_text(encoding="utf-8", errors="replace")
            assert MARK not in text and seed not in text and "AGE-SECRET-KEY" not in text, f
    assert "AGE-SECRET-KEY" in (kit.prover / "keys" / "xfer.agekey").read_text()


@needs_bash
def test_teampc_kit_gemma3_end_to_end(tmp_path, lab):
    kit = Kit(tmp_path / "teampc", lab)
    kit.install()
    out = kit.sh("dp_register.sh", "gemma3")
    assert "Proof verified successfully" in out and "status active" in out
    entry = kit.gw_register("gemma3")
    assert entry["capacity"] == 256 and entry["trailing"] == "gemma" and entry["stop_ids"] == [106, 1]
    o = lab.run("sess-kit-g-0001", engine=lab.gemma, free=f"회의록 세 줄 요약 {MARK}")
    assert o.action == "PASS" and lab.sample(o)
    [sid] = kit.pull()
    kit.sh("dp_round.sh", "intake")
    kit.sh("dp_round.sh", "prove")
    work = kit.plain / "prover" / "work" / sid
    prep = json.loads((work / "prep.json").read_text(encoding="utf-8"))
    bundle = json.loads((work / f"{sid}.bundle.json").read_text(encoding="utf-8"))["bundle"]
    assert prep["status"] == "ok" and prep["window"] == bundle["window"] == len(bundle["input_ids"]) + bundle["gen"]["max_new_tokens"]
    assert bundle["model_input"].startswith("<bos>") and bundle["input_ids"][0] == 2
    prompt = (work / "prompt.txt").read_text(encoding="utf-8")
    assert prompt == bundle["model_input"][len("<bos>"):] and prompt.endswith("<start_of_turn>model\n")  # 끝 줄바꿈 유지
    head = dptools.read_proof_head(kit.plain / "handoff" / f"{sid}.bin")
    assert head["tokens"] == bundle["input_ids"] and head["prompt"] == prompt
    kit.sh("dp_round.sh", "verify")
    v = json.loads((kit.plain / "verifier" / f"{sid}.verify.json").read_text(encoding="utf-8"))
    assert v["verify_exit"] == 0 and v["equal"] is True and v["within_limit"] is True  # 증명 쪽이 106 뒤로 이어져도 일치(좁은 규칙)
    for step in ("aux", "result", "outtake", "cleanup"):
        kit.sh("dp_round.sh", step)
    assert kit.push()["attached"] == 1 and lab.audit_of(o)["code"] == "A-OK"
    # 정수화 뒤집기 → A-QNT(보조 판정: 서빙 = 승인 실수 모델), extract-logits 진단도 남긴다
    o2 = lab.run("sess-kit-g-0002", engine=lab.gemma, free=f"두 줄 요약 {MARK}")
    assert lab.sample(o2)
    [sid2] = kit.pull()
    out = kit.sh("dp_round.sh", MOCK_DP_FLIP_AT="1", DP_DIAG="1")
    assert "진단:" in out, out
    assert kit.push()["attached"] == 1 and lab.audit_of(o2)["code"] == "A-QNT", out
    a = lab.audit_of(o2)
    assert a["first_divergence"] == 1 and a["aux_check"]["equal"] is True


# -------------------------------------------------------------------------------------------------------------------------------
# gw 쪽: 팀 PC 등록 항목(core 상태 덮어쓰기)과 봉인 저장소 묶음·결과 옮기기(lab.tools.dp_xfer)
# -------------------------------------------------------------------------------------------------------------------------------
def test_registry_overlay_takes_teampc_registration_but_not_model_changes(tmp_path):
    from backend.audit.registry import Registry

    base = Registry.load(ROOT / "config" / "audit" / "dp_registry", env={})
    doc = json.loads((ROOT / "config" / "audit" / "dp_registry" / "dp-gpt2.json").read_text(encoding="utf-8"))
    over = tmp_path / "dp_registry"
    over.mkdir()
    (over / "gpt2.json").write_text(json.dumps({**doc, "status": "active", "vk_sha256": "a" * 64}), encoding="utf-8")
    (over / "bad.json").write_text("{", encoding="utf-8")
    (over / "swap.json").write_text(json.dumps({**doc, "dp_reg_id": "dp-gemma3", "model_hash": "b" * 64}), encoding="utf-8")
    reg, skipped = base.with_overlay(over)
    assert reg.get("dp-gpt2").active and reg.get("dp-gpt2").vk_sha256 == "a" * 64
    assert reg.get("dp-gemma3") == base.get("dp-gemma3")  # 모델이 바뀐 항목은 무시
    assert len(skipped) == 2 and any("bad.json" in s for s in skipped) and any("swap.json" in s for s in skipped)
    assert base.with_overlay(tmp_path / "none")[0] is base


def test_c1_gemma3_teampc_registration_overlays_the_image_entry_with_pinned_tokenizer(tmp_path, monkeypatch):
    # w3-review-C C-1: 이미지 등록부의 dp-gemma3 tokenizer_sha256 이 null 이면, 팀 PC dptools registry 가 받은 파일 해시로 채운
    # 항목이 고정 칸 불일치로 버려져 Gemma 3 감사가 켜지지 않았다. 고정 리비전의 토크나이저 해시를 양쪽에 두고(이미지 값이 null 인
    # 칸을 덮어쓰게 하지는 않는다: 서명 없는 덮어쓰기를 넓히지 않음) 같은 등록 흐름으로 active 가 되는지 본다
    from argparse import Namespace

    from backend.audit.registry import Entry, Registry

    models = dptools.load_models(KIT / "models.json")
    image_dir = ROOT / "config" / "audit" / "dp_registry"
    base = Registry.load(image_dir, env={})
    for key in ("gpt2", "gemma3"):
        m = models[key]
        img = base.get(m["dp_reg_id"])
        assert img.tokenizer == "hf" and img.tokenizer_sha256 == m["files"]["tokenizer.json"] == m["entry"]["tokenizer_sha256"]
        assert all(m["files"][n] for n in dptools.MODEL_FILES)  # 세 파일 모두 고정(첫 내려받기 값을 믿지 않는다, M-5)
    # 팀 PC 가 고정값과 같은 파일을 받았을 때 dptools registry 가 만드는 항목(파일 해시 계산만 흉내 낸다)
    monkeypatch.setattr(dptools, "check_model_dir", lambda d, m, record=None: dict(m["files"]))
    monkeypatch.setattr(dptools, "sha256_concat", lambda paths: "c" * 64)
    keys = tmp_path / "keys" / "gemma3"
    keys.parent.mkdir()
    keys.with_suffix(".vk").write_bytes(b"verifying key")
    over = tmp_path / "dp_registry"
    dptools.cmd_registry(Namespace(models=str(KIT / "models.json"), key="gemma3", model_dir=str(tmp_path), records=None, keys=str(keys),
                                   status="active", version=1, baseline=None, out=str(over / "dp-gemma3.json"), record=None, skip_pk=True))
    reg, skipped = base.with_overlay(over)
    e = reg.get("dp-gemma3")
    assert skipped == [] and e.active and e.vk_sha256 == toks.file_sha256(keys.with_suffix(".vk"))
    assert reg.match(e.model_id, e.model_hash) is e and e.tokenizer_sha256 == models["gemma3"]["files"]["tokenizer.json"]
    # VM(n2sf-vm.sh audit-register)은 이 VM 등록부의 고정 해시와 같은 토크나이저만 core 상태에 둔다: Gemma 도 이제 고정값이 있다
    assert json.loads((image_dir / "dp-gemma3.json").read_text(encoding="utf-8"))["tokenizer_sha256"] == e.tokenizer_sha256
    # 덮는 항목이 토크나이저 해시를 바꾸면 버린다. 이미지 값이 null 이어도 덮어 채우지 못한다((b) 안을 쓰지 않음)
    doc = json.loads((over / "dp-gemma3.json").read_text(encoding="utf-8"))
    (over / "dp-gemma3.json").write_text(json.dumps({**doc, "tokenizer_sha256": "d" * 64}), encoding="utf-8")
    reg2, skipped2 = base.with_overlay(over)
    assert not reg2.get("dp-gemma3").active and len(skipped2) == 1
    (over / "dp-gemma3.json").write_text(json.dumps(doc), encoding="utf-8")
    nulled = Registry([Entry.parse({**json.loads((image_dir / "dp-gemma3.json").read_text(encoding="utf-8")), "tokenizer_sha256": None})])
    reg3, skipped3 = nulled.with_overlay(over)
    assert not reg3.get("dp-gemma3").active and len(skipped3) == 1


def test_dp_xfer_moves_only_ciphertext_out_and_results_in(tmp_path):
    import io
    import tarfile

    from lab.tools import dp_xfer

    outbox, inbox = dp_xfer.folders({"N2SF_AUDIT_DIR": str(tmp_path / "audit")})
    assert outbox == tmp_path / "audit" / "dp" / "outbox" and inbox == tmp_path / "audit" / "dp" / "inbox"
    outbox.mkdir(parents=True)
    for name in ("smp-20261212-0001.bundle.age", "smp-20261212-0001.bundle.age.sha256", "notes.txt", "smp-20261212-0001.json"):
        (outbox / name).write_bytes(b"x")
    buf = io.BytesIO()
    assert dp_xfer.pack_outbox(outbox, buf) == ["smp-20261212-0001.bundle.age", "smp-20261212-0001.bundle.age.sha256"]
    buf.seek(0)
    with tarfile.open(fileobj=buf) as t:
        assert t.getnames() == ["smp-20261212-0001.bundle.age", "smp-20261212-0001.bundle.age.sha256"]

    src = io.BytesIO()
    with tarfile.open(fileobj=src, mode="w") as t:
        for name, data in (("./smp-20261212-0001.result.json", b"{}"), ("./xfer-manifest.sha256", b"h  n\n"), ("./../evil.json", b"1"),
                           ("./dp_registry-gpt2.json", b"{}"), ("./smp-20261212-0002.result.json", b"y" * (dp_xfer.MAX_BYTES + 1))):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("./smp-20261212-0003.result.json")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        t.addfile(link)
    src.seek(0)
    took, dropped = dp_xfer.unpack_inbox(src, inbox)
    assert took == ["xfer-manifest.sha256", "smp-20261212-0001.result.json"]
    assert sorted(dropped) == ["../evil.json", "dp_registry-gpt2.json", "smp-20261212-0002.result.json", "smp-20261212-0003.result.json"]
    assert sorted(p.name for p in inbox.iterdir()) == ["smp-20261212-0001.result.json", "xfer-manifest.sha256"]
    assert not (tmp_path / "audit" / "dp" / "evil.json").exists()
    assert dp_xfer.status(outbox, inbox) == {"outbox_bundles": 1, "inbox_waiting": 1, "inbox_processed": 0, "inbox_rejected": 0, "manifest": True}


def test_vm_and_pc_tools_carry_the_audit_transfer_commands():
    vm = (ROOT / "deploy" / "vm" / "common" / "n2sf-vm.sh").read_text(encoding="utf-8")
    for cmd in ("audit-out)", "audit-in)", "audit-status)", "audit-register)", "audit-force)", "keys)", "mem)"):
        assert f"\n  {cmd}" in vm
    ps = (ROOT / "deploy" / "virtualbox" / "n2sf.ps1").read_bytes()
    assert ps.startswith(b"\xef\xbb\xbf") and b"\r\n" not in ps
    text = ps.decode("utf-8")
    for name in ('"audit" { $code = Cmd-Audit }', '"zone-check" { $code = Cmd-ZoneCheck }', '"memory" { $code = Cmd-Memory }',
                 '"snapshot" { $code = Cmd-Snapshot }'):
        assert name in text
    # 원격 명령 문자열에 큰따옴표를 넣지 않는다(5.1 네이티브 인자 변환)
    for line in text.splitlines():
        if "Invoke-Vm" in line and "dp-xfer" in line:
            assert line.count('"') == 4, line
    assert "lab/tools/dp_xfer.py" in (ROOT / "Dockerfile").read_text(encoding="utf-8")


def test_kit_builder_carries_scripts_and_lib_copy_but_no_deepprove_or_mock(tmp_path):
    from lab.tools import teampc_kit
    out = tmp_path / "kit"
    names = teampc_kit.build(out)
    assert {"dptools.py", "lib.sh", "dp_round.sh", "dp_install.sh", "models.json", "README.md", "license-check.txt"} <= set(names)
    assert {f"lib/{m}" for m in teampc_kit.LIB_MODULES} <= set(names)
    assert not [n for n in names if teampc_kit.DENY.search(n) or "mock" in n]
    assert teampc_kit.check(out) == []
    assert all(b"\r\n" not in (out / n).read_bytes() for n in names)  # 팀 PC 스크립트는 LF
    # 꾸러미 안의 lib 사본만으로 돈다(저장소 밖, 격리 모드)
    r = subprocess.run([sys.executable, "-I", "-X", "utf8", str(out / "dptools.py"), "models", "--key", "gpt2"], capture_output=True, text=True, encoding="utf-8",
                       cwd=tmp_path, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["dp_reg_id"] == "dp-gpt2"
    (out / "dp_round.sh").write_text("echo changed\n", encoding="utf-8")
    (out / "extra.bin").write_bytes(b"x")
    problems = teampc_kit.check(out)
    assert "해시 불일치: dp_round.sh" in problems and "목록에 없는 파일: extra.bin" in problems
    with pytest.raises(SystemExit):
        teampc_kit.build(out)  # 비어 있지 않은 폴더에는 만들지 않는다


def test_vm_code_bundle_leaves_out_teampc_kit_and_mock_prover():
    from lab.tools import vm_bundle
    names = [p.as_posix() for p in vm_bundle._code_members(False)]
    assert "lab/tools/dp_xfer.py" in names and "deploy/vm/common/n2sf-vm.sh" in names
    assert not [n for n in names if n.startswith(("deploy/teampc/", "testkit/audit/mock_deepprove/"))]


def test_gw_core_reads_the_registered_tokenizer_so_long_gpt2_inputs_can_be_sampled(tmp_path):
    # 한국어 요청은 GPT-2 로 256 토큰을 넘어 노드가 앞을 자른다. core 에 토크나이저가 없으면 다시 만들지 못하고 출력 결속도 확인할
    # 수 없어 표본에서 빠진다(no_tokenizer). audit register 가 고정 해시 토크나이저를 core 상태(audit/tokenizers/<등록 ID>)에 두면 고른다
    pytest.importorskip("tokenizers")
    src = ROOT / "lab" / "models" / "hf" / "gpt2" / "tokenizer.json"
    if not src.is_file():
        pytest.skip("GPT-2 가중치를 받지 않았다(lab/models/hf/gpt2)")
    from backend.audit.bundle import reproducible, tokenizer_for
    from backend.audit.registry import Registry
    from backend.audit.service import AuditService
    from backend.common.prompt_builder import gpt2_input, render_gpt2
    lab = AuditLab(tmp_path)
    svc = AuditService.build(lab.state, None, lab.world.store, lab.world.pipeline.core.importer.node_keys, env=lab.env)
    tok_dir = lab.state / "audit" / "tokenizers"
    assert svc.sampler.tokenizer_dir == tok_dir  # 환경 변수가 없으면 core 상태 폴더
    entry = Registry.load().get("dp-gpt2")
    assert entry.tokenizer == "hf" and toks.file_sha256(src) == entry.tokenizer_sha256
    messages = lab.run("sess-tok-0001").audit_material["outbound_body"]["messages"]
    real = toks.load(src.parent, entry.tokenizer_sha256)
    node_input = gpt2_input(messages, real, entry.prompt_limit)
    assert len(real.encode(render_gpt2(messages))) > entry.prompt_limit >= len(node_input.ids)  # 노드가 앞을 잘랐다
    assert node_input.truncated and node_input.roundtrip  # 왕복되는 자리에서 잘라 노드가 n2sf_gen 을 낸다
    gen = {"input_ids": node_input.ids, "model_input_sha256": node_input.sha256}
    assert tokenizer_for(entry, tok_dir) is None and not reproducible(entry, messages, gen, None)
    (tok_dir / "dp-gpt2").mkdir(parents=True)
    shutil.copyfile(src, tok_dir / "dp-gpt2" / "tokenizer.json")
    assert reproducible(entry, messages, gen, tokenizer_for(entry, tok_dir))
    (tok_dir / "dp-gpt2" / "tokenizer.json").write_bytes(src.read_bytes() + b" ")  # 해시가 다르면 쓰지 않는다
    assert tokenizer_for(entry, tok_dir) is None
    # PC 도구가 고정 해시가 같은 토크나이저만 보내고, VM 이 이 VM 등록부의 해시와 다시 대조해 core 상태에 둔다
    ps = (ROOT / "deploy" / "virtualbox" / "n2sf.ps1").read_text(encoding="utf-8-sig")
    reg = ps[ps.index("function Audit-Register"):ps.index("function Audit-Pull")]
    assert "tokenizer_sha256" in reg and '"tokenizer-" + $d.dp_reg_id + ".json"' in reg and "$toks" in reg
    vm = (ROOT / "deploy" / "vm" / "common" / "n2sf-vm.sh").read_text(encoding="utf-8")
    block = vm[vm.index("\n  audit-register)"):vm.index("\n  audit-force)")]
    assert 'config/audit/dp_registry", rid + ".json"' in block and '"$t/tokenizer.json"' in block
    req = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    node_req = (ROOT / "requirements-node.txt").read_text(encoding="utf-8")
    pin = re.search(r"^tokenizers==\S+$", node_req, re.M).group(0)
    assert pin in req.splitlines()  # core 이미지도 노드와 같은 판
