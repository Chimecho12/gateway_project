"""core 안 사후 표본 감사 조립(표본 선정·내보내기·결과 반입·만료). 판정 기록 저장소(VerdictStore)의 디렉터리 잠금을 core 가
쥐고 있으므로 첨부·대장 쓰기는 core 프로세스 안에서만 한다.

열쇠·자료(provision 이 core 상태 폴더에 둔다. KEY_PLACEMENT 가 정본)
  keys/dp_store_key.json        표본 봉인 열쇠(DP-STORE-01)
  keys/dp_export_signing.json   묶음 서명 열쇠(AUDIT-EXPORT-01)
  rings/dp_result.json          팀 PC 결과 서명 공개키(AUDIT-RESULT-01)
  audit/xfer_recipients.txt     묶음 암호화 수신자(age 공개키). 비어 있으면 표본만 보관하고 내보내지 않는다
  audit/dp_registry/*.json      팀 PC 등록 항목(vk_sha256·status·baseline). 이미지 등록부의 같은 등록 ID 를 덮는다
  audit/tokenizers/<등록 ID>/tokenizer.json  등록부 tokenizer hf 항목의 토크나이저(공개 파일, tokenizer_sha256 과 대조).
                                없으면 잘린 긴 입력(GPT-2 256 토큰 초과 등)을 다시 만들지 못해 표본에서 뺀다
폴더(환경 변수): N2SF_DP_DIR(기본 <감사 저장소>/dp: samples/), N2SF_DP_OUTBOX(기본 <dp>/outbox), N2SF_DP_INBOX(기본 <dp>/inbox),
N2SF_AUDIT_TOKENIZER_DIR(기본 <상태>/audit/tokenizers, 등록 ID 별 tokenizer.json). 열쇠가 없으면(옛 상태 폴더) 감사를 끈 채 core 는 그대로 돈다.
읽기 보기(samples·registry·baseline·ledger·proposals)는 원문·토큰 열·request_id 원값 없이 참조값·상태·해시·수치만 낸다.
"""
from __future__ import annotations

import json
import logging
import os
import statistics
import time
from pathlib import Path

from backend.common.sealed import StoreKey
from backend.common.signing import KeyRing, SigningKey, VerifyKey

from . import agefile
from .baseline import aggregate
from .bundle import EXPORT_KEY_FILE, BundleExporter
from .registry import Registry, Settings, daily_cap_for
from .report import RESULT_RING_FILE, ResultImporter, sample_states
from .sampler import AuditMaterial, AuditSampler
from .store import KEY_FILE as STORE_KEY_FILE
from .store import DpSampleStore

log = logging.getLogger("n2sf.audit")


def _read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


class AuditService:
    def __init__(self, settings: Settings, registry: Registry, samples: DpSampleStore, ledger, exporter: BundleExporter,
                 ring: KeyRing, inbox: Path | None, clock=time.time, tokenizer_dir: Path | None = None) -> None:
        self.settings = settings
        self.registry = registry
        self.ledger = ledger
        self.clock = clock
        self.importer = ResultImporter(settings, registry, samples, ledger, exporter, ring, inbox, clock)
        self.sampler = AuditSampler(settings, registry, samples, ledger, exporter, on_bind_failure=self.importer.bind_failed, clock=clock,
                                    tokenizer_dir=tokenizer_dir)
        self.samples = samples
        self.exporter = exporter
        self.errors = 0

    @classmethod
    def build(cls, state: Path, audit_dir: Path | None, ledger, node_keys: dict[str, VerifyKey], env: dict | None = None,
              clock=time.time) -> "AuditService | None":
        env = os.environ if env is None else env
        keys = Path(state) / "keys"
        if not (keys / STORE_KEY_FILE).is_file() or not (keys / EXPORT_KEY_FILE).is_file():
            log.info("사후 표본 감사 열쇠가 없어 감사를 끈다(옛 상태 폴더)")
            return None
        settings = Settings.load(env=env)
        registry, skipped = Registry.load(env=env).with_overlay(Path(state) / "audit" / "dp_registry")
        for why in skipped:
            log.warning("팀 PC 등록 항목을 쓰지 않는다: %s", why)
        dp_dir = env.get("N2SF_DP_DIR")
        base = Path(dp_dir) if dp_dir else (Path(audit_dir) / "dp" if audit_dir is not None else None)
        samples = DpSampleStore(base, StoreKey.from_record(_read(keys / STORE_KEY_FILE)))
        outbox = Path(env["N2SF_DP_OUTBOX"]) if env.get("N2SF_DP_OUTBOX") else (base / "outbox" if base is not None else None)
        inbox = Path(env["N2SF_DP_INBOX"]) if env.get("N2SF_DP_INBOX") else (base / "inbox" if base is not None else None)
        for d in (outbox, inbox):
            if d is not None:
                d.mkdir(parents=True, exist_ok=True)
        recipients = agefile.read_recipients(Path(state) / "audit" / agefile.RECIPIENTS_FILE)
        ring_path = Path(state) / "rings" / RESULT_RING_FILE
        ring = KeyRing([VerifyKey.from_record(r) for r in _read(ring_path)]) if ring_path.is_file() else KeyRing()
        tok_dir = Path(env["N2SF_AUDIT_TOKENIZER_DIR"]) if env.get("N2SF_AUDIT_TOKENIZER_DIR") else Path(state) / "audit" / "tokenizers"
        exporter = BundleExporter(SigningKey.from_record(_read(keys / EXPORT_KEY_FILE)), recipients, outbox, node_keys, tok_dir, clock)
        return cls(settings, registry, samples, ledger, exporter, ring, inbox, clock, tok_dir)

    # core 가 부르는 곳 -------------------------------------------------------------------------------------------------
    def after_response(self, material: AuditMaterial | None) -> str | None:
        """응답을 보낸 뒤(BackgroundTasks). 예외는 삼키고 셈만 한다(실시간 처리에 영향 없음)."""
        if material is None:
            return None
        try:
            return self.sampler.consider(material)
        except Exception as exc:  # 감사 실패는 실시간 판정을 바꾸지 않는다
            self.errors += 1
            self.sampler.why[f"error:{type(exc).__name__}"] = self.sampler.why.get(f"error:{type(exc).__name__}", 0) + 1
            log.warning("표본 처리 실패(%s)", type(exc).__name__)
            return None

    def tick(self) -> dict:
        """주기 작업: 대기 표본 내보내기 재시도 → 결과 반입 → 만료."""
        out = {"exported": 0, "attached": 0, "rejected": 0, "expired": 0}
        try:
            for sid, st in sample_states(self.ledger.dp_rows()).items():
                if st.get("state") == "sampled" and self.samples.exists(sid) and self.sampler.export(sid):
                    out["exported"] += 1
            polled = self.importer.poll()
            out["attached"], out["rejected"] = polled["attached"], polled["rejected"]
            out["expired"] = self.importer.expire()
        except Exception as exc:
            self.errors += 1
            log.warning("감사 주기 작업 실패(%s)", type(exc).__name__)
        return out

    # 읽기 보기 ---------------------------------------------------------------------------------------------------------
    def samples_view(self, limit: int = 200) -> list[dict]:
        states = sample_states(self.ledger.dp_rows())
        attached = {r["sample_id"]: r for r in self.ledger.audit_rows()}
        rows = []
        for sid, st in states.items():
            a = attached.get(sid) or {}
            rows.append({"sample_id": sid, "request_ref": st.get("request_ref"), "dest_id": st.get("dest_id"), "dp_reg_id": st.get("dp_reg_id"),
                         "state": st.get("state"), "purged": bool(st.get("purged")), "expires_at": st.get("expires_at"), "window": st.get("window"),
                         "code": a.get("code") or st.get("code"), "updated": st.get("updated")})
        return rows[-limit:]

    def ledger_view(self, limit: int = 200) -> list[dict]:
        return self.ledger.dp_rows(limit=limit)

    def proposals_view(self) -> list[dict]:
        return self.ledger.dp_rows(events=("proposal",))

    def baseline_view(self) -> list[dict]:
        out = []
        for e in self.registry.entries.values():
            codes = [r["code"] for r in self.ledger.audit_rows() if r.get("dp_reg_id") == e.dp_reg_id]
            out.append({"dp_reg_id": e.dp_reg_id, "baseline": (e.summary() or {}).get("baseline"),
                        "aggregate": aggregate(codes, e.baseline, self.settings.window_n)})
        return out

    def weekly_view(self, days: int = 7) -> dict:
        """주간 대장(FR-DPL-03)과 선정 → 첨부 시간(NFR-DPP-04). 수치·코드·참조 ID 만."""
        now = self.clock()
        since = now - days * 86400
        rows = self.ledger.dp_rows()
        sampled_at = {r["sample_id"]: r["ts"] for r in rows if r.get("event") == "sampled" and r.get("sample_id")}
        attached = [r for r in self.ledger.audit_rows() if (r.get("attached_at") or 0) >= since]
        by_code: dict[str, int] = {}
        for r in attached:
            by_code[r["code"]] = by_code.get(r["code"], 0) + 1
        turn = sorted((r["attached_at"] - sampled_at[r["sample_id"]]) / 3600 for r in attached if r.get("sample_id") in sampled_at)
        excluded: dict[str, int] = {}
        for r in rows:
            if r.get("event") == "excluded" and r.get("ts", 0) >= since:
                excluded[r.get("reason", "-")] = excluded.get(r.get("reason", "-"), 0) + 1

        def median(values: list[float]) -> float | None:
            return round(statistics.median(values), 3) if values else None

        pending = [st for st in sample_states(rows).values() if st.get("state") in ("sampled", "exported")]
        prove_median = median([r["prove_sec"] for r in attached if isinstance(r.get("prove_sec"), (int, float))])
        allowed = daily_cap_for(prove_median / 60) if prove_median else None  # FR-DPS-05: 하루 처리 가능 건수의 1/3
        return {
            "days": days, "since": round(since, 3), "sampled": sum(1 for t in sampled_at.values() if t >= since), "excluded": excluded,
            "attached": len(attached), "by_code": by_code,
            "prove_sec_median": prove_median,
            "cap_check": {"daily_cap": self.settings.daily_cap, "allowed": allowed,
                          "ok": None if allowed is None else self.settings.daily_cap <= allowed},
            "verify_sec_median": median([r["verify_sec"] for r in attached if isinstance(r.get("verify_sec"), (int, float))]),
            "turnaround_hours": {"median": median(turn), "max": round(turn[-1], 3) if turn else None,
                                 "over_24h": sum(1 for t in turn if t > 24)},
            "pending": len(pending), "pending_over_24h": sum(1 for st in pending if now - (sampled_at.get(st["sample_id"]) or now) > 86400),
            "registries": [{"dp_reg_id": b["dp_reg_id"], "baseline_id": (b["baseline"] or {}).get("baseline_id"), "aggregate": b["aggregate"]}
                           for b in self.baseline_view()],
        }

    def stats(self) -> dict:
        return {"enabled": self.settings.enabled, "force": self.settings.force, "rate": self.settings.rate, "daily_cap": self.settings.daily_cap,
                "export_ready": self.exporter.ready, "sampler": dict(self.sampler.counts), "why": dict(self.sampler.why), "importer": dict(self.importer.counts),
                "errors": self.errors, "registry_active": sum(1 for e in self.registry.entries.values() if e.active)}
