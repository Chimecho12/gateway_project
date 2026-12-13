"""감사 묶음 내보내기(FR-DPA-01~04, IF-DP-02).

표본을 열어 결속을 다시 확인한다(실패면 A-BND):
  노드 증거 서명(승인 노드 키) · 보낸 외부용 확인서 해시(xcert_hash) · 재조립 본문과 확인서 안 salt 로 request_digest ·
  응답에서 증거를 뺀 response_digest · 증거 해시(판정 때 기록한 evidence_hash) · 등록 항목의 model_id·model_hash ·
  공용 규칙(prompt_builder)으로 다시 만든 모델 입력의 SHA-256 = n2sf_gen.model_input_sha256 ·
  입력 재토큰화 = input_ids, 출력 왕복(되돌린 글을 다시 토큰화해도 같은 ID, 출력 상한에서 끊긴 마지막 덜 찬
  글자 하나만 예외: output_roundtrips)·서빙 글과 같음(토크나이저가 없으면 묶음을 만들지 않는다: no_tokenizer) ·
  창(입력 토큰 + max_new_tokens) ≤ 등록 용량, 출력 길이 ≤ max_new_tokens.
통과하면 묶음 1판(audit_bundle.schema.json)을 만들어 Ed25519(AUDIT-EXPORT-01)로 서명한 봉투 {bundle, sig} 를
age(X25519 수신자)로 암호화해 outbox/<sample_id>.bundle.age 와 .sha256 을 쓴다. 묶음 해시(bundle_sha256)는 봉투의 JCS 해시다.
묶음에는 request_id 원값 대신 request_ref, 사용자·단말 원값 없음. 모델 입력과 토큰은 팀 PC 증명에 필요해 담는다(암호화).
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from backend.common import xcert
from backend.common import tokenizer as toks
from backend.common.binding import EVIDENCE_FIELD, body_digest, certificate_hash, response_digest
from backend.common.canonical import canonical_json, hash_obj, sha256_hex
from backend.common.filelock import atomic_write
from backend.common.prompt_builder import ModelInput, chat_messages, gpt2_input, render_gemma, render_gpt2, sha256_text
from backend.common.schema import errors as schema_errors
from backend.common.signing import SigningKey, VerifyKey, verify_detached

from . import agefile
from .registry import Entry

EXPORT_KID = "AUDIT-EXPORT-01"
EXPORT_KEY_FILE = "dp_export_signing.json"
BUNDLE_VERSION = "1"
GEN_FIELD = "n2sf_gen"


class BindingFailure(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def tokenizer_for(entry: Entry, tokenizer_dir: Path | None = None):
    """등록 항목의 토크나이저(없으면 None: 입력 ID 는 노드 값을 쓰고 팀 PC 가 다시 토큰화해 맞댄다)."""
    if entry.tokenizer == "toy-gpt2":
        return toks.adapt(toks.toy_for("gpt2"))
    if entry.tokenizer == "toy-gemma3":
        return toks.adapt(toks.toy_for("gemma3"))
    if entry.tokenizer == "hf" and tokenizer_dir is not None and (Path(tokenizer_dir) / entry.dp_reg_id / "tokenizer.json").is_file():
        try:
            return toks.load(Path(tokenizer_dir) / entry.dp_reg_id, entry.tokenizer_sha256)
        except (ImportError, toks.TokenizerError):
            return None
    return None


def tokenizer_present(entry: Entry, tokenizer_dir: Path | None = None) -> bool:
    """토크나이저 파일이 놓였는가(읽지 않는 가벼운 확인, 운영 점검용. 해시 대조는 tokenizer_for 가 한다)."""
    if entry.tokenizer in ("toy-gpt2", "toy-gemma3"):
        return True
    return entry.tokenizer == "hf" and tokenizer_dir is not None and (Path(tokenizer_dir) / entry.dp_reg_id / "tokenizer.json").is_file()


def rebuild_input(entry: Entry, messages: list[dict], gen: dict, tokenizer) -> ModelInput:
    """공용 규칙으로 모델 입력을 다시 만든다. 토크나이저가 없으면 글은 규칙 그대로(자르지 않은 경우만 해시가 맞는다)."""
    if entry.prompt_rule == "gemma3":
        text = render_gemma(chat_messages(messages))
        ids = tokenizer.encode(text, add_special_tokens=False) if tokenizer is not None else list(gen["input_ids"])
        return ModelInput(text, ids)
    if tokenizer is not None:
        return gpt2_input(messages, tokenizer, entry.prompt_limit or 10 ** 9)
    return ModelInput(render_gpt2(messages), list(gen["input_ids"]))


def reproducible(entry: Entry, messages: list[dict], gen: dict, tokenizer) -> bool:
    """표본 선정 때 쓰는 가벼운 확인: 다시 만든 모델 입력의 해시가 노드 값과 같은가."""
    try:
        return rebuild_input(entry, messages, gen, tokenizer).sha256 == gen["model_input_sha256"]
    except (KeyError, TypeError, ValueError):
        return False


def recipient_fps(recipients: list[str]) -> list[str]:
    """age 공개키마다 SHA-256(정렬). 묶음 안에는 공개키 자체 대신 이 값만 둔다."""
    return sorted({sha256_hex(r.strip().encode("ascii")) for r in recipients})


def window_of(gen: dict) -> int:
    return len(gen["input_ids"]) + int(gen["max_new_tokens"])


INCOMPLETE_TAIL_MAX = 3  # UTF-8 한 글자(4바이트 이하)가 덜 찬 꼬리: 바이트 BPE 토큰 3개 이하


def output_roundtrips(tokenizer, visible: list[int], finish_reason: str, max_new_tokens: int) -> bool:
    """출력 ID 를 글로 되돌려 다시 토큰화하면 같은 ID 인가(FR-DPA-02 출력 왕복).

    예외 하나: 출력 상한에서 멈춰(finish_reason length, 길이 = max_new_tokens) 마지막 글자가 UTF-8 바이트 중간에서 끊긴 경우다.
    그 꼬리는 글로 되돌릴 수 없어(대체 문자 U+FFFD) 왕복이 원리상 안 된다. 꼬리(최대 INCOMPLETE_TAIL_MAX 토큰)가 대체 문자로만
    되돌아가고, 꼬리를 뺀 앞부분이 왕복하며 대체 문자가 없을 때만 통과로 본다(CR-D8-20). 그 밖에는 모두 실패(A-BND)."""
    ids = list(visible)

    def back(part: list[int]) -> str:
        return tokenizer.decode(part, skip_special_tokens=False)

    full = back(ids)
    if tokenizer.encode(full, add_special_tokens=False) == ids:
        return True
    if finish_reason != "length" or len(ids) != int(max_new_tokens):
        return False
    for k in range(1, min(INCOMPLETE_TAIL_MAX, len(ids) - 1) + 1):
        head = ids[:-k]
        text = back(head)
        if "\ufffd" in text or tokenizer.encode(text, add_special_tokens=False) != head:
            continue
        rest = full[len(text):] if full.startswith(text) else None
        return bool(rest) and set(rest) == {"\ufffd"}
    return False


def check_binding(sample: dict, entry: Entry, node_keys: dict[str, VerifyKey], tokenizer=None) -> ModelInput:
    payload = sample.get("node_payload")
    cert = sample.get("sent_certificate")
    body = sample.get("outbound_body")
    if not (isinstance(payload, dict) and isinstance(cert, dict) and isinstance(body, dict)):
        raise BindingFailure("material")
    evidence = payload.get(EVIDENCE_FIELD)
    if not isinstance(evidence, dict) or schema_errors("node_evidence", evidence):
        raise BindingFailure("evidence_format")
    key = node_keys.get(evidence.get("node_kid"))
    if key is None or not verify_detached(key, evidence):
        raise BindingFailure("evidence_signature")
    if hash_obj(evidence) != sample.get("evidence_hash"):
        raise BindingFailure("evidence_hash")
    if certificate_hash(cert) != evidence["xcert_hash"]:
        raise BindingFailure("xcert_hash")
    salt = xcert.carried_salt(cert, None)
    if not isinstance(salt, str) or body_digest(salt, body) != evidence["request_digest"] or cert.get("body_digest") != evidence["request_digest"]:
        raise BindingFailure("request_digest")
    if response_digest(payload) != evidence["response_digest"]:
        raise BindingFailure("response_digest")
    if evidence["model_id"] != entry.model_id or evidence["model_hash"] != entry.model_hash:
        raise BindingFailure("model")
    gen = payload.get(GEN_FIELD)
    if not isinstance(gen, dict) or schema_errors("node_gen", gen):
        raise BindingFailure("gen_format")
    if tokenizer is None:  # 출력 글 ↔ 출력 토큰 결속을 건너뛴 묶음은 만들지 않는다(표본 선정이 먼저 거른다)
        raise BindingFailure("no_tokenizer")
    try:
        mi = rebuild_input(entry, body["messages"], gen, tokenizer)
    except (KeyError, TypeError, ValueError) as exc:
        raise BindingFailure("model_input") from exc
    if sha256_text(mi.text) != gen["model_input_sha256"]:
        raise BindingFailure("model_input")
    if list(mi.ids) != list(gen["input_ids"]):
        raise BindingFailure("input_ids")
    out = list(gen["output_token_ids"])
    if len(out) > int(gen["max_new_tokens"]) or window_of(gen) > entry.capacity:
        raise BindingFailure("capacity")
    stops = set(entry.stop_ids)
    visible = out[:-1] if out and out[-1] in stops else out
    if not output_roundtrips(tokenizer, visible, str(gen.get("finish_reason")), int(gen["max_new_tokens"])):
        raise BindingFailure("output_roundtrip")
    try:
        content = payload["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise BindingFailure("output_text") from exc
    if tokenizer.decode(visible, skip_special_tokens=True).strip() != content:
        raise BindingFailure("output_text")
    return mi


@dataclass(frozen=True)
class Exported:
    sample_id: str
    bundle_sha256: str
    path: Path | None
    window: int


class BundleExporter:
    def __init__(self, key: SigningKey, recipients: list[str], outbox: Path | None, node_keys: dict[str, VerifyKey],
                 tokenizer_dir: Path | None = None, clock=time.time) -> None:
        if key.key_id != EXPORT_KID:
            raise ValueError("내보내기 서명 열쇠 ID 가 다르다")
        self.key = key
        self.recipients = list(recipients)
        self.outbox = Path(outbox) if outbox is not None else None
        self.node_keys = node_keys
        self.tokenizer_dir = tokenizer_dir
        self.clock = clock

    @property
    def ready(self) -> bool:
        return bool(self.recipients) and self.outbox is not None

    def build(self, sample: dict, entry: Entry) -> dict:
        """서명한 봉투(암호화 전). 결속 실패면 BindingFailure."""
        mi = check_binding(sample, entry, self.node_keys, tokenizer_for(entry, self.tokenizer_dir))
        payload = sample["node_payload"]
        ev, gen = payload[EVIDENCE_FIELD], payload[GEN_FIELD]
        bundle = {
            "bundle_version": BUNDLE_VERSION, "sample_id": sample["sample_id"], "request_ref": sample["request_ref"],
            "dp_reg_id": entry.dp_reg_id, "vk_sha256": entry.vk_sha256, "capacity": entry.capacity, "trailing": entry.trailing,
            "evidence": {k: ev[k] for k in ("xcert_hash", "request_digest", "response_digest", "model_id", "model_hash", "node_kid", "processed_at")}
                        | {"evidence_hash": sample["evidence_hash"]},
            "model_input": mi.text, "input_ids": list(mi.ids), "output_ids": list(gen["output_token_ids"]),
            "gen": {"max_new_tokens": int(gen["max_new_tokens"]), "ignore_eos": False, "finish_reason": gen["finish_reason"], "temperature": 0},
            "window": len(mi.ids) + int(gen["max_new_tokens"]),
            "expires_at": sample["expires_at"], "exported_at": round(float(self.clock()), 3),
            "recipient_fps": recipient_fps(self.recipients),  # 서명 범위 안 수신자 문맥(서명 뒤 암호화의 은밀한 재전달 방지)
        }
        found = schema_errors("audit_bundle", bundle)
        if found:
            raise BindingFailure("bundle_schema")
        return {"bundle": bundle, "sig": {"key_id": self.key.key_id, "alg": "Ed25519", "value": self.key.sign(canonical_json(bundle))}}

    def export(self, sample: dict, entry: Entry) -> Exported:
        envelope = self.build(sample, entry)
        digest = hash_obj(envelope)
        path = None
        if self.ready:
            assert self.outbox is not None
            data = agefile.encrypt(canonical_json(envelope), self.recipients)
            path = self.outbox / f"{sample['sample_id']}.bundle.age"
            atomic_write(path, data, durable=True)
            atomic_write(path.with_name(path.name + ".sha256"), f"{sha256_hex(data)}  {path.name}\n".encode("ascii"), durable=True)
        return Exported(sample["sample_id"], digest, path, envelope["bundle"]["window"])

    def remove(self, sample_id: str) -> None:
        if self.outbox is None:
            return
        for name in (f"{sample_id}.bundle.age", f"{sample_id}.bundle.age.sha256"):
            p = self.outbox / name
            if p.exists():
                p.unlink()
