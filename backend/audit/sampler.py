"""표본 선정(FR-DPS-01~03·05, IF-DP-11).

core 가 단말에 응답을 보낸 뒤(BackgroundTasks) 부른다. 실시간 판정·지연에 끼지 않고, 예외는 삼키고 셈만 한다(호출자).
  선정   secrets 난수로 rate 비율(표본 강제 모드면 모두), 하루 상한(daily_cap, KST 날짜) 안에서만
  대상   PASS·외부 목적지·반입 판정 통과(증거 유효)·n2sf_gen 형식·active 등록 항목(model_id·model_hash)·등록 항목의
         토크나이저(없으면 출력 글 ↔ 출력 토큰 결속을 확인할 수 없어 no_tokenizer 로 뺀다)·모델 입력 재현·
         창(입력 토큰 + max_new_tokens) ≤ 용량. 고른 요청이 대상이 아니면 제외 사유만 대장에 남긴다(원문 없음)
  노드 점검  등록 모델로 응답했는데 n2sf_gen 이 없으면 no_gen_meta 에 등록 ID 를 붙여 남기고, 같은 목적지에서 되풀이되면
         결과 반입 쪽(ResultImporter.missing_meta)이 노드 점검 제안(check_node)을 만든다(닫는 방향 제안만, 사람이 결정)
  보관   표본 ID smp-YYYYMMDD-NNNN, 만료 = 선정 + retention_days. 표본은 DpSampleStore 에 봉인하고 대장에는 참조값·해시만
  내보내기 수신자·outbox 가 준비돼 있으면 바로 묶음을 내보낸다. 결속 실패면 A-BND 로 첨부하고 평문을 지운다
audit.sampled 는 감사 대장(S 구역)에만 남기고 경로 관제 텔레메트리에는 보내지 않는다(텔레메트리 스키마 그대로).
"""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from backend.common.schema import errors as schema_errors

from .bundle import GEN_FIELD, BindingFailure, BundleExporter, reproducible, tokenizer_for, window_of
from .registry import Registry, Settings
from .store import DpSampleStore

KST = timezone(timedelta(hours=9))


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, KST).isoformat(timespec="seconds")


def parse_iso(text: str) -> float:
    return datetime.fromisoformat(text).timestamp()


@dataclass(frozen=True)
class AuditMaterial:
    """파이프라인이 Outcome 에 실어 주는 감사 재료(메모리에만, 판정 기록에는 넣지 않는다)."""
    request_ref: str
    dest_id: str
    policy_version: str
    sent_certificate: dict = field(repr=False)
    outbound_body: dict = field(repr=False)
    node_payload: dict = field(repr=False)
    evidence_hash: str = ""
    model_id: str = ""
    model_hash: str = ""


class AuditSampler:
    def __init__(self, settings: Settings, registry: Registry, samples: DpSampleStore, ledger, exporter: BundleExporter | None,
                 on_bind_failure=None, clock=time.time, tokenizer_dir=None, on_missing_meta=None) -> None:
        self.settings = settings
        self.registry = registry
        self.samples = samples
        self.ledger = ledger  # VerdictStore(append_dp, dp_rows)
        self.exporter = exporter
        self.on_bind_failure = on_bind_failure  # (sample_id, request_ref, dest_id, dp_reg_id) → A-BND 첨부
        self.on_missing_meta = on_missing_meta  # (request_ref, dest_id, dp_reg_id) → 되풀이되면 노드 점검 제안
        self.clock = clock
        self.tokenizer_dir = tokenizer_dir
        self._lock = threading.Lock()
        self._export_lock = threading.Lock()  # 응답 뒤 처리와 주기 작업이 같은 표본을 두 번 내보내지 않게 한다
        self.counts = {"seen": 0, "selected": 0, "sampled": 0, "excluded": 0, "capped": 0, "exported": 0, "bind_failed": 0, "errors": 0}
        self.why: dict[str, int] = {}  # 사유 코드별 건수(excluded:<사유>, bind:<사유>, 서비스가 error:<예외 이름>). 운영 점검용, 원문 없음

    def _selected(self) -> bool:
        if self.settings.force:
            return True
        scale = 1_000_000
        return secrets.randbelow(scale) < int(round(self.settings.rate * scale))

    def ledger_state(self, sample_id: str) -> str | None:
        """대장에서 본 표본의 마지막 상태(report.sample_states 와 같은 규칙: 제안·제외·거부·삭제 사건은 상태를 바꾸지 않는다)."""
        state = None
        for r in self.ledger.dp_rows():
            if r.get("sample_id") == sample_id and r.get("event") not in ("proposal", "excluded", "rejected", "purged"):
                state = r.get("event")
        return state

    def _today_count(self, day: str) -> int:
        prefix = f"smp-{day}-"
        return sum(1 for r in self.ledger.dp_rows(events=("sampled",)) if str(r.get("sample_id", "")).startswith(prefix))

    def _exclude(self, material: AuditMaterial, reason: str, dp_reg_id: str | None = None) -> None:
        self.counts["excluded"] += 1
        self.why[f"excluded:{reason}"] = self.why.get(f"excluded:{reason}", 0) + 1
        self.ledger.append_dp({"ts": round(self.clock(), 3), "event": "excluded", "request_ref": material.request_ref, "dest_id": material.dest_id,
                               "dp_reg_id": dp_reg_id, "reason": reason})

    def consider(self, material: AuditMaterial) -> str | None:
        """표본으로 삼았으면 표본 ID. 고르지 않았거나 대상이 아니면 None."""
        return self.consider_detail(material).get("sample_id")

    def consider_detail(self, material: AuditMaterial) -> dict:
        """consider 와 같고, 결과를 {"outcome", "reason", "dp_reg_id", "sample_id", "exported"} 로 돌려준다.
        outcome: off(감사 끔) | not_selected(비율에서 빠짐) | excluded(대상 아님, reason 은 대장 excluded 의 사유) | capped(하루 상한) |
        sampled(봉인 보관, exported 는 바로 내보냈는지)."""
        self.counts["seen"] += 1
        if not self.settings.enabled:
            return {"outcome": "off"}
        if not self._selected():
            return {"outcome": "not_selected"}
        self.counts["selected"] += 1
        payload = material.node_payload
        gen = payload.get(GEN_FIELD) if isinstance(payload, dict) else None
        if not isinstance(gen, dict) or schema_errors("node_gen", gen):
            # 등록 모델로 응답하고도 메타데이터를 빼면 감사를 피할 수 있다(H-3): 등록 ID 를 붙여 남기고 되풀이를 센다
            claimed = self.registry.match(material.model_id, material.model_hash)
            self._exclude(material, "no_gen_meta", claimed.dp_reg_id if claimed is not None else None)
            if claimed is not None and self.on_missing_meta is not None:
                self.on_missing_meta(material.request_ref, material.dest_id, claimed.dp_reg_id)
            return {"outcome": "excluded", "reason": "no_gen_meta", "dp_reg_id": claimed.dp_reg_id if claimed is not None else None}
        entry = self.registry.match(material.model_id, material.model_hash)
        if entry is None:
            self._exclude(material, "not_registered")
            return {"outcome": "excluded", "reason": "not_registered"}
        tokenizer = tokenizer_for(entry, self.tokenizer_dir)
        if tokenizer is None:  # 출력 글 ↔ 출력 토큰 결속을 확인할 수 없는 표본은 고르지 않는다(닫는 쪽, H-1)
            self._exclude(material, "no_tokenizer", entry.dp_reg_id)
            return {"outcome": "excluded", "reason": "no_tokenizer", "dp_reg_id": entry.dp_reg_id}
        messages = material.outbound_body.get("messages") if isinstance(material.outbound_body, dict) else None
        if not isinstance(messages, list) or not reproducible(entry, messages, gen, tokenizer):
            self._exclude(material, "input_not_reproducible", entry.dp_reg_id)
            return {"outcome": "excluded", "reason": "input_not_reproducible", "dp_reg_id": entry.dp_reg_id}
        if window_of(gen) > entry.capacity or len(gen["output_token_ids"]) > int(gen["max_new_tokens"]):
            self._exclude(material, "capacity", entry.dp_reg_id)
            return {"outcome": "excluded", "reason": "capacity", "dp_reg_id": entry.dp_reg_id}
        now = self.clock()
        with self._lock:
            day = datetime.fromtimestamp(now, KST).strftime("%Y%m%d")
            n = self._today_count(day)
            if n >= self.settings.daily_cap:
                self.counts["capped"] += 1
                return {"outcome": "capped", "dp_reg_id": entry.dp_reg_id}
            sample_id = f"smp-{day}-{n + 1:04d}"
            expires_at = iso(now + self.settings.retention_days * 86400)
            sample = {"sample_id": sample_id, "request_ref": material.request_ref, "dest_id": material.dest_id,
                      "policy_version": material.policy_version, "sampled_at": iso(now), "expires_at": expires_at, "dp_reg_id": entry.dp_reg_id,
                      "sent_certificate": material.sent_certificate, "outbound_body": material.outbound_body,
                      "node_payload": material.node_payload, "evidence_hash": material.evidence_hash}
            self.samples.put(sample_id, sample)
            self.ledger.append_dp({"ts": round(now, 3), "event": "sampled", "sample_id": sample_id, "request_ref": material.request_ref,
                                   "dest_id": material.dest_id, "dp_reg_id": entry.dp_reg_id, "expires_at": expires_at,
                                   "window": window_of(gen), "policy_version": material.policy_version})
        self.counts["sampled"] += 1
        exported = self.export(sample_id)
        return {"outcome": "sampled", "sample_id": sample_id, "dp_reg_id": entry.dp_reg_id, "exported": exported}

    def export(self, sample_id: str) -> bool:
        """보관한 표본을 묶음으로 내보낸다(수신자·outbox 가 없으면 기다림). 결속 실패면 A-BND."""
        if self.exporter is None or not self.exporter.ready:
            return False
        with self._export_lock:
            return self._export(sample_id)

    def _export(self, sample_id: str) -> bool:
        if self.ledger_state(sample_id) != "sampled":  # 다른 쪽이 이미 내보냈거나 닫았다
            return False
        sample = self.samples.get(sample_id)
        entry = self.registry.get(sample["dp_reg_id"])
        if entry is None:
            return False
        try:
            out = self.exporter.export(sample, entry)
        except BindingFailure as exc:
            if exc.reason == "no_tokenizer":  # 고른 뒤 토크나이저가 빠졌다: 결속 실패가 아니므로 기다린다(기한이 지나면 A-EXP)
                self.why["export:no_tokenizer"] = self.why.get("export:no_tokenizer", 0) + 1
                return False
            self.counts["bind_failed"] += 1
            self.why[f"bind:{exc.reason}"] = self.why.get(f"bind:{exc.reason}", 0) + 1
            self.ledger.append_dp({"ts": round(self.clock(), 3), "event": "bind_failed", "sample_id": sample_id, "request_ref": sample["request_ref"],
                                   "dest_id": sample["dest_id"], "dp_reg_id": entry.dp_reg_id, "reason": exc.reason, "code": "A-BND"})
            if self.on_bind_failure is not None:
                self.on_bind_failure(sample_id, sample["request_ref"], sample["dest_id"], entry.dp_reg_id)
            return False
        self.counts["exported"] += 1
        self.ledger.append_dp({"ts": round(self.clock(), 3), "event": "exported", "sample_id": sample_id, "request_ref": sample["request_ref"],
                               "dest_id": sample["dest_id"], "dp_reg_id": entry.dp_reg_id, "bundle_sha256": out.bundle_sha256, "window": out.window})
        return True
