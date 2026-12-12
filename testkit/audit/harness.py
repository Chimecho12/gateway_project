"""사후 표본 감사 시험 한 벌(시험 세계 + core 감사 열쇠 + 모의 등록부 + 모의 팀 PC + AuditService). 시험(test_dp_audit)과
지연 측정(testkit.bench.audit_latency)이 같이 쓴다. 감사용 모의 모델은 testkit/audit/models 의 가중치 JSON(flavor gpt2·gemma3)이다.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from backend.audit import baseline as stats
from backend.audit.bundle import EXPORT_KEY_FILE, EXPORT_KID
from backend.audit.sampler import AuditMaterial
from backend.audit.service import AuditService
from backend.audit.store import KEY_FILE as STORE_KEY_FILE
from backend.audit.store import KEY_KID as STORE_KID
from backend.common.sealed import StoreKey
from backend.common.signing import KeyRing, SigningKey
from backend.gateway.core.pipeline import SendResult
from backend.node.runtime import NodeRuntime
from backend.node.serving.engine import MockEngine
from testkit.audit.mock_teampc import MockTeamPC, mock_vk
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import build_world

ROOT = Path(__file__).resolve().parents[2]
MODELS = ROOT / "testkit" / "audit" / "models"
GPT2 = MODELS / "mock-gpt2.weights.json"
GPT2_SWAP = MODELS / "mock-gpt2-swap.weights.json"
GEMMA = MODELS / "mock-gemma3.weights.json"
MARK = "감사표본전용문장"
FREE_TEXT = f"짧게 요약해 주세요. {MARK}"
DAY = 86400


class Sender:
    def __init__(self, world, engine: MockEngine, swap: MockEngine, mode: str = "normal", gen_meta: bool = True) -> None:
        self.rt = NodeRuntime(key=world.node_keys["NODE-EXT-01"], precheck=world.node_ext, engine=engine,
                              swap_engine=lambda: swap, clock=lambda: world.clock[0], gen_meta=gen_meta)
        self.rt.set_mode(mode)

    async def __call__(self, dest, envelope: dict, path_mode: str) -> SendResult:
        status, payload = self.rt.handle(envelope["certificate"], envelope["salt"], envelope["body"])
        return SendResult(status, payload, None, "relay-test-1", "ohttp")


def _entry(reg: str, engine: MockEngine, *, rule: str, capacity: int, stop: list[int], trailing: str, base: dict | None) -> dict:
    return {"dp_reg_id": reg, "version": 1, "model_id": engine.model_id, "model_hash": engine.model_hash, "capacity": capacity,
            "prompt_rule": rule, "prompt_limit": 256 if rule == "gpt2" else None, "tokenizer": f"toy-{rule}", "tokenizer_sha256": None,
            "stop_ids": stop, "trailing": trailing, "status": "active", "vk_sha256": mock_vk(reg), "baseline": base}


class AuditLab:
    """감사 시험 한 벌: 시험 세계(core 파이프라인) + core 상태 폴더(감사 열쇠) + 등록부 + 모의 팀 PC + AuditService."""

    def __init__(self, tmp: Path, *, register_teampc: bool = True, config: dict | None = None, force: bool = True) -> None:
        self.gpt2, self.swap, self.gemma = MockEngine(GPT2), MockEngine(GPT2_SWAP), MockEngine(GEMMA)
        self.world = build_world(extra_models=((self.gpt2.model_id, self.gpt2.model_hash), (self.gemma.model_id, self.gemma.model_hash)))
        self.client = ManifestClient(self.world.catalog, self.world.documents, self.world.user_keys["user-001"])
        self.state = tmp / "core"
        (self.state / "keys").mkdir(parents=True)
        self.export_key = SigningKey.generate(EXPORT_KID)
        (self.state / "keys" / STORE_KEY_FILE).write_text(json.dumps(StoreKey.generate(STORE_KID).to_record()), encoding="utf-8")
        (self.state / "keys" / EXPORT_KEY_FILE).write_text(json.dumps(self.export_key.to_record()), encoding="utf-8")
        reg = tmp / "registry"
        reg.mkdir()
        base = stats.baseline_record(baseline_id="bl-mock-gpt2-1", dp_reg_id="dp-mock-gpt2", dataset_version="lab-20", measured_at="2026-12-12",
                                     method="mock", n=20, k=20, window_n=20, sample_refs=[])
        (reg / "dp-mock-gpt2.json").write_text(json.dumps(_entry("dp-mock-gpt2", self.gpt2, rule="gpt2", capacity=512, stop=[50256],
                                                                 trailing="none", base=base)), encoding="utf-8")
        (reg / "dp-mock-gemma3.json").write_text(json.dumps(_entry("dp-mock-gemma3", self.gemma, rule="gemma3", capacity=256, stop=[106, 1],
                                                                   trailing="gemma", base=None)), encoding="utf-8")
        self.outbox, self.inbox, self.dp_dir = tmp / "outbox", tmp / "inbox", tmp / "dp"
        self.env = {"N2SF_DP_REGISTRY_DIR": str(reg), "N2SF_DP_DIR": str(self.dp_dir), "N2SF_DP_OUTBOX": str(self.outbox),
                    "N2SF_DP_INBOX": str(self.inbox), "N2SF_AUDIT_FORCE": "1" if force else "0"}
        if config is not None:
            (tmp / "audit.json").write_text(json.dumps(config), encoding="utf-8")
            self.env["N2SF_AUDIT_CONFIG"] = str(tmp / "audit.json")
        self.teampc = MockTeamPC({"dp-mock-gpt2": self.gpt2, "dp-mock-gemma3": self.gemma}, KeyRing([self.export_key.verify_key()]))
        if register_teampc:
            self.teampc.register(self.state)
        self.service = self.build_service()

    def build_service(self) -> AuditService:
        svc = AuditService.build(self.state, None, self.world.store, self.world.pipeline.core.importer.node_keys, env=self.env,
                                 clock=lambda: self.world.clock[0])
        assert svc is not None
        return svc

    def run(self, session: str, engine: MockEngine | None = None, mode: str = "normal", gen_meta: bool = True, free: str | None = None,
            startup_check: bool = False):
        if free is not None:  # 자유 질의(짧은 입력)
            body = self.client.request("TPL-FREE-01", session, model="ext-gpt2").free_text(free).build()
        else:
            body = (self.client.request("TPL-SUMMARY-01", session, model="ext-gpt2").slot("length", "3문장").slot("lang", "한국어로")
                    .document("D-1001").free_text(FREE_TEXT).build())
        sender = Sender(self.world, engine or self.gpt2, self.swap, mode, gen_meta)
        if startup_check:  # 노드 기동 결정성 점검(NFR-DPL-02)
            self.last_determinism = sender.rt.determinism_check()
        return asyncio.run(self.world.pipeline.handle(body, sender, self.world.pipeline.meta()))

    def sample(self, out) -> str | None:
        assert out.audit_material is not None
        return self.service.after_response(AuditMaterial(**out.audit_material))

    def audit_of(self, out) -> dict | None:
        return self.world.store.audit_of(out.record["request_ref"])

    def events(self, sid: str) -> list[str]:
        return [r["event"] for r in self.world.store.dp_rows() if r.get("sample_id") == sid]
