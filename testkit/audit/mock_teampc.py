"""모의 팀 PC(D7 전 흐름 시험 전용). 실제 팀 PC 꾸러미·모의 DeepProve 실행 파일·계정 분리는 D8 에서 만든다.

게이트웨이 outbox 의 묶음(.bundle.age + .sha256)을 받아: 해시 확인 → age 복호화(팀 PC 신원) → 묶음 서명(AUDIT-EXPORT-01) 확인 →
'증명'(등록 항목의 승인 모델로 model_input 만 보고 다시 생성: DeepProve one-shot 흉내) → '검증'(창·입력 토큰 재현) →
토큰 단위 대조(backend.audit.classify, Gemma 는 좁은 trailing 규칙) → 불일치면 보조 판정(승인 실수 모델 재실행, L 모드) →
audit_result 1판을 AUDIT-RESULT-01 로 서명해 inbox 에 쓰고 xfer-manifest.sha256 을 쓴다.
고장 주입: flip_at[sample_id] = 위치(정수화 뒤집기 → 정직 불일치 A-QNT), verify_fail(검증 실패 → A-VRF),
gemma_trailing(증명 쪽이 <end_of_turn> 뒤로 더 이어짐. 일치로 봐야 한다).
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from backend.audit import agefile
from backend.audit.bundle import recipient_fps
from backend.audit.classify import compare, sample_code
from backend.audit.report import MANIFEST, RESULT_KID, RESULT_RING_FILE
from backend.common import tokenizer as toks
from backend.common.canonical import canonical_json, hash_obj, sha256_hex
from backend.common.signing import KeyRing, SigningKey, sign_object
from backend.node.serving.engine import MockEngine

GEMMA_EOS = 1


def mock_vk(dp_reg_id: str) -> str:
    """모의 검증 키 해시(등록 항목 vk_sha256 과 맞춘다)."""
    return hashlib.sha256(f"mock-vk:{dp_reg_id}".encode()).hexdigest()


class MockTeamPC:
    def __init__(self, engines: dict[str, MockEngine], export_ring: KeyRing) -> None:
        self.identity, self.recipient = agefile.generate_identity()
        self.recipient_fp = recipient_fps([self.recipient])[0]
        self.result_key = SigningKey.generate(RESULT_KID)
        self.engines = engines  # dp_reg_id → 승인 모델(증명·보조 판정 모두 이 모델)
        self.export_ring = export_ring
        self.flip_at: dict[str, int] = {}
        self.verify_fail: set[str] = set()
        self.gemma_trailing = True
        self.seen: list[dict] = []  # 받은 묶음(시험이 창·누출을 본다)

    def register(self, core_state: Path) -> None:
        """팀 PC 등록 흉내: 결과 서명 공개키와 age 수신자를 게이트웨이 core 상태 폴더에 둔다."""
        (core_state / "rings").mkdir(parents=True, exist_ok=True)
        (core_state / "rings" / RESULT_RING_FILE).write_text(json.dumps([self.result_key.verify_key().to_record()]), encoding="utf-8")
        (core_state / "audit").mkdir(parents=True, exist_ok=True)
        (core_state / "audit" / agefile.RECIPIENTS_FILE).write_text(f"# 모의 팀 PC\n{self.recipient}\n", encoding="utf-8")

    def _decode(self, engine: MockEngine, model_input: str) -> list[int]:
        tok = toks.adapt(engine.tokenizer)
        return tok.encode(engine.complete(model_input), add_special_tokens=False) + [engine.stop_ids[0]]

    def _prove(self, b: dict) -> list[int]:
        engine = self.engines[b["dp_reg_id"]]
        out = self._decode(engine, b["model_input"])
        if b["trailing"] == "gemma" and self.gemma_trailing:  # DeepProve 는 <end_of_turn> 뒤로 eos 까지 이어 쓸 수 있다
            out = out + toks.adapt(engine.tokenizer).encode("\n", add_special_tokens=False) + [GEMMA_EOS]
        return out

    def result_for(self, envelope: dict) -> dict:
        sig = envelope["sig"]
        assert self.export_ring.verify(sig["key_id"], canonical_json(envelope["bundle"]), sig["value"]), "묶음 서명 불일치"
        b = envelope["bundle"]
        assert self.recipient_fp in b["recipient_fps"], "이 팀 PC 앞으로 서명된 묶음이 아니다"  # 다른 곳으로 다시 암호화한 묶음 거부
        self.seen.append(b)
        sid = b["sample_id"]
        engine = self.engines[b["dp_reg_id"]]
        tok = toks.adapt(engine.tokenizer)
        prompt_match = tok.encode(b["model_input"], add_special_tokens=b["trailing"] != "gemma") == b["input_ids"]
        window_ok = b["window"] == len(b["input_ids"]) + b["gen"]["max_new_tokens"] and b["window"] <= b["capacity"]
        proven = self._prove(b)
        if sid in self.flip_at:
            i = self.flip_at[sid]
            proven = proven[:i] + [proven[i] + 1] + proven[i + 1:]
        verify_exit = 1 if (sid in self.verify_fail or not window_ok) else 0
        equal, first, match_len = compare(b["output_ids"], proven, b["trailing"])
        aux_equal = None if equal else (self._decode(engine, b["model_input"]) == b["output_ids"])
        code = sample_code(verify_exit=verify_exit, prompt_match=prompt_match, equal=equal, aux_equal=aux_equal)
        proof = b"DPLLMPF1" + canonical_json({"model": b["dp_reg_id"], "tokens": proven, "max_context": b["window"]})
        result = {
            "result_version": "1", "sample_id": sid, "request_ref": b["request_ref"], "dp_reg_id": b["dp_reg_id"], "code": code,
            "trust_mode": "L",
            "aux_check": None if aux_equal is None else {"label": "보조", "equal": aux_equal, "settings_sha256": hash_obj({"greedy": True})},
            "proof_sha256": sha256_hex(proof), "vk_sha256": mock_vk(b["dp_reg_id"]), "verify_exit": verify_exit,
            "prove_sec": 1.5, "verify_sec": 0.4, "peak_rss_mib": 512.0,
            "first_divergence": first, "match_len": match_len, "baseline_id": None, "bundle_sha256": hash_obj(envelope),
            "tool": {"deepprove_commit": "mock", "dptools_sha256": "0" * 64},
            "produced_at": time.strftime("%Y-%m-%dT%H:%M:%S+09:00"),
        }
        return sign_object(self.result_key, result)

    def process(self, outbox: Path, inbox: Path) -> list[dict]:
        inbox.mkdir(parents=True, exist_ok=True)
        results, manifest = [], []
        for path in sorted(outbox.glob("smp-*.bundle.age")):
            data = path.read_bytes()
            expected = path.with_name(path.name + ".sha256").read_text(encoding="ascii").split()[0]
            assert sha256_hex(data) == expected, "전달 해시 불일치"
            signed = self.result_for(json.loads(agefile.decrypt(data, [self.identity])))
            raw = json.dumps(signed, ensure_ascii=False).encode("utf-8")
            name = f"{signed['sample_id']}.result.json"
            (inbox / name).write_bytes(raw)
            manifest.append(f"{sha256_hex(raw)}  {name}")
            results.append(signed)
        if manifest:
            (inbox / MANIFEST).write_text("\n".join(manifest) + "\n", encoding="ascii")
        return results
