"""DeepProve 등록부와 감사 설정(FR-DPR-03·06, IF-DP-01, FR-DPS-02·05, plan D-8).

등록부는 모델(노드 처리 증거의 model_id + 가중치 해시 model_hash)마다 한 항목이다(dp_registry.schema.json).
  dp_reg_id      등록 ID(감사 묶음·결과·첨부가 이 값으로 묶인다)
  capacity       증명 용량(GPT-2 512, Gemma 3 256. 대안 128). 창 = 입력 토큰 + max_new_tokens 가 이 안이어야 표본이 된다
  prompt_rule    gpt2 | gemma3 (backend.common.prompt_builder 의 규칙), prompt_limit(GPT-2 256, 모의는 없음)
  tokenizer      none | toy-gpt2 | toy-gemma3 | hf(tokenizer_sha256 와 대조해 N2SF_AUDIT_TOKENIZER_DIR/<dp_reg_id> 에서 읽음)
  trailing       none | gemma(Gemma 3 만: 서빙 출력이 <end_of_turn> 으로 끝나고 증명 출력이 그 앞을 그대로 이으면 일치)
  status         pending(팀 PC 등록 전) | active(표본 대상) | retired
  vk_sha256      팀 PC 등록 때 정한 검증 키 해시(결과 반입 때 대조). baseline 은 기준선 기록(없으면 집계 판정을 하지 않는다)
등록부 파일은 config/audit/dp_registry/*.json(이미지 안, 읽기 전용) 또는 N2SF_DP_REGISTRY_DIR. 키·증명 파일은 두지 않는다.
팀 PC 등록(vk_sha256·status·baseline)은 core 상태 폴더 audit/dp_registry/*.json 에 두고 같은 등록 ID 를 덮는다(with_overlay).
덮는 항목은 모델(model_id·model_hash)·용량·입력 규칙·토크나이저 해시를 바꿀 수 없다(바뀌면 무시하고 기록만. 이미지 값이 null 인 칸도
채울 수 없다: 서명 없는 덮어쓰기를 넓히지 않으려고 이미지 등록부에 고정 해시를 둔다). 형식이 틀린 파일도 무시한다.
설정(config/audit/audit.json, N2SF_AUDIT_CONFIG): enabled, rate, daily_cap, retention_days, proof_retention_days, window_n,
prove_timeout_min, verify_limit_sec, force(표본 강제 모드: 기준선 수집 때 상한 안에서 모든 대상 요청을 고른다).
하루 상한 기본값은 floor(480 ÷ 증명 중앙 분 ÷ 3) 로 정한다(daily_cap_for).
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from backend.common.schema import check as schema_check

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REGISTRY_DIR = ROOT / "config" / "audit" / "dp_registry"
DEFAULT_CONFIG = ROOT / "config" / "audit" / "audit.json"


class RegistryError(ValueError):
    pass


@dataclass(frozen=True)
class Settings:
    enabled: bool = True
    rate: float = 0.05
    daily_cap: int = 5
    retention_days: int = 7
    proof_retention_days: int = 30
    window_n: int = 20
    prove_timeout_min: int = 60
    verify_limit_sec: int = 10
    force: bool = False

    @classmethod
    def load(cls, path: Path | None = None, env: dict | None = None) -> "Settings":
        env = os.environ if env is None else env
        path = Path(env.get("N2SF_AUDIT_CONFIG") or path or DEFAULT_CONFIG)
        doc = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        known = {k: doc[k] for k in cls.__dataclass_fields__ if k in doc}
        s = cls(**known)
        if env.get("N2SF_AUDIT") in ("0", "1"):
            s = cls(**{**s.__dict__, "enabled": env["N2SF_AUDIT"] == "1"})
        if env.get("N2SF_AUDIT_FORCE") in ("0", "1"):
            s = cls(**{**s.__dict__, "force": env["N2SF_AUDIT_FORCE"] == "1"})
        if not (0 <= s.rate <= 1) or s.daily_cap < 0 or s.retention_days < 1 or s.window_n < 1:
            raise RegistryError("감사 설정 값이 범위를 벗어났다")
        return s


def daily_cap_for(median_prove_minutes: float, work_minutes: int = 480, share: int = 3) -> int:
    """하루 표본 상한 = floor(근무 480분 ÷ 증명 중앙 분 ÷ 3). 최소 1."""
    if median_prove_minutes <= 0:
        raise ValueError("중앙 분")
    per_day = int(round(work_minutes / median_prove_minutes, 6))  # 0.025분 같은 값의 부동소수 오차(19199.99…)를 없앤다
    return max(1, per_day // share)


@dataclass(frozen=True)
class Entry:
    dp_reg_id: str
    model_id: str
    model_hash: str
    capacity: int
    prompt_rule: str
    status: str
    trailing: str = "none"
    tokenizer: str = "none"
    tokenizer_sha256: str | None = None
    prompt_limit: int | None = None
    stop_ids: tuple[int, ...] = ()
    vk_sha256: str | None = None
    baseline: dict | None = None
    doc: dict = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def parse(cls, doc: dict) -> "Entry":
        schema_check("dp_registry", doc)
        return cls(doc["dp_reg_id"], doc["model_id"], doc["model_hash"], int(doc["capacity"]), doc["prompt_rule"], doc["status"],
                   doc.get("trailing", "none"), doc.get("tokenizer", "none"), doc.get("tokenizer_sha256"), doc.get("prompt_limit"),
                   tuple(doc.get("stop_ids", [])), doc.get("vk_sha256"), doc.get("baseline"), doc)

    @property
    def active(self) -> bool:
        """표본 대상. 검증 키 해시가 없는 항목은 결과를 대조할 수 없으므로 status 가 active 여도 대상이 아니다."""
        return self.status == "active" and self.vk_sha256 is not None

    def summary(self) -> dict:
        """화면·관제용(해시·수치만)."""
        b = self.baseline or {}
        return {"dp_reg_id": self.dp_reg_id, "model_id": self.model_id, "model_hash": self.model_hash, "capacity": self.capacity,
                "status": self.status, "trailing": self.trailing, "vk_sha256": self.vk_sha256, "prompt_rule": self.prompt_rule,
                "baseline": {k: b.get(k) for k in ("baseline_id", "n", "k", "ci95", "u", "window_n", "m_star", "measured_at", "method")} if b else None}


class Registry:
    def __init__(self, entries: list[Entry]) -> None:
        ids = [e.dp_reg_id for e in entries]
        if len(set(ids)) != len(ids):
            raise RegistryError("등록 ID 가 겹친다")
        self.entries = {e.dp_reg_id: e for e in entries}

    @classmethod
    def load(cls, directory: Path | None = None, env: dict | None = None) -> "Registry":
        env = os.environ if env is None else env
        d = Path(env.get("N2SF_DP_REGISTRY_DIR") or directory or DEFAULT_REGISTRY_DIR)
        docs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(d.glob("*.json"))] if d.is_dir() else []
        return cls([Entry.parse(doc) for doc in docs])

    def with_overlay(self, directory: Path | None) -> tuple["Registry", list[str]]:
        """팀 PC 등록 항목으로 같은 등록 ID 를 덮은 새 등록부와, 무시한 파일 이름(사유) 목록."""
        entries, skipped = dict(self.entries), []
        if directory is None or not Path(directory).is_dir():
            return self, skipped
        for p in sorted(Path(directory).glob("*.json")):
            try:
                e = Entry.parse(json.loads(p.read_text(encoding="utf-8")))
            except (ValueError, OSError) as exc:  # 형식 오류(스키마·JSON)
                skipped.append(f"{p.name}: 형식({type(exc).__name__})")
                continue
            base = entries.get(e.dp_reg_id)
            fixed = ("model_id", "model_hash", "capacity", "prompt_rule", "prompt_limit", "tokenizer", "tokenizer_sha256", "stop_ids", "trailing")
            if base is not None and any(getattr(base, k) != getattr(e, k) for k in fixed):
                skipped.append(f"{p.name}: 모델·용량·입력 규칙이 이미지 등록부와 다르다")
                continue
            entries[e.dp_reg_id] = e
        return Registry(list(entries.values())), skipped

    def get(self, dp_reg_id: str) -> Entry | None:
        return self.entries.get(dp_reg_id)

    def match(self, model_id: str, model_hash: str) -> Entry | None:
        """노드 증거의 (model_id, model_hash) 에 맞는 active 항목(여럿이면 None: 모호하면 표본으로 삼지 않는다)."""
        found = [e for e in self.entries.values() if e.active and e.model_id == model_id and e.model_hash == model_hash]
        return found[0] if len(found) == 1 else None

    def summary(self) -> list[dict]:
        return [e.summary() for e in self.entries.values()]
