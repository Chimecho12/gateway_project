"""결과 반입·첨부·집계·제안·만료(FR-DPL-01~03, FR-DPC-03~05, IF-DP-08, FR-LOG-09).

inbox/<sample_id>.result.json(팀 PC 가 AUDIT-RESULT-01 로 서명한 audit_result 1판)을 받는다. 같은 폴더에 xfer-manifest.sha256 이
있으면 그 목록의 해시와 맞아야 한다. 확인 순서: 스키마 → 서명(core/rings/dp_result.json) → 표본이 내보냄 상태(대기)인가 →
request_ref·dp_reg_id·bundle_sha256(내보낸 봉투 해시)이 대장과 같은가 → 등록 항목의 vk_sha256 과 같은가.
맞지 않으면 붙이지 않고 rejected/ 로 옮겨 사유만 대장에 남긴다. 맞으면:
  첨부(판정 기록 audit 칸)  코드·trust_mode·proof_sha256·vk_sha256·verify_exit·prove_sec·verify_sec·first_divergence·baseline_id·
                            aggregate(게이트웨이가 같은 등록 항목의 최근 window_n 건으로 셈. 팀 PC 값은 믿지 않는다)
  제안                      A-MDL 또는 G-ALM → 목적지 정지 제안, A-VRF 가 창 안에 2건 이상 → 증명자 점검 제안,
                            A-BND 가 창 안에 2건 이상 → 노드 점검 제안(사람이 control 에서 결정)
  평문 삭제                 표본 암호 삭제, outbox 묶음 삭제, 대장 resulted·purged
만료(retention_days)가 지난 대기 표본은 A-EXP 로 첨부하고 지운다. 첨부·대장·제안에는 원문·토큰 열·request_id 원값이 없다.
등록 모델로 응답했는데 n2sf_gen 이 없는 요청(no_gen_meta)이 같은 목적지의 최근 window_n 건 가운데 MISSING_META_ALERT 건 이상이면
노드 점검 제안을 한 번 만든다(missing_meta). 삭제가 실패해 대장은 닫혔는데 평문이 남은 표본은 주기 작업의 쓸어내기(sweep)가 지운다.
"""
from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

from backend.common.canonical import sha256_hex
from backend.common.codes_audit import TEAMPC_CODES
from backend.common.schema import errors as schema_errors
from backend.common.signing import KeyRing, verify_object

from . import baseline as stats
from .bundle import BundleExporter
from .registry import Registry, Settings
from .sampler import parse_iso
from .store import SAMPLE_ID, DpSampleStore

RESULT_KID = "AUDIT-RESULT-01"
RESULT_RING_FILE = "dp_result.json"
MANIFEST = "xfer-manifest.sha256"
PENDING_STATES = ("sampled", "exported")
FINAL_EVENTS = ("resulted", "expired", "bind_failed")
MISSING_META_ALERT = 3  # 같은 목적지 최근 window_n 건 중 등록 모델의 메타데이터 누락이 이만큼이면 노드 점검 제안(시작값, CR-W4-03)


def sample_states(rows: list[dict]) -> dict[str, dict]:
    """대장 행으로 표본별 상태를 만든다(마지막 사건이 상태)."""
    out: dict[str, dict] = {}
    for r in rows:
        sid = r.get("sample_id")
        if not sid or r.get("event") in ("proposal", "excluded", "rejected"):
            continue
        cur = out.setdefault(sid, {"sample_id": sid})
        for k in ("request_ref", "dest_id", "dp_reg_id", "expires_at", "window", "bundle_sha256", "code"):
            if r.get(k) is not None:
                cur[k] = r[k]
        ev = r["event"]
        if ev == "purged":
            cur["purged"] = True
            cur.setdefault("state", "purged")
        else:
            cur["state"] = ev
        cur["updated"] = r.get("ts")
    return out


class ResultImporter:
    def __init__(self, settings: Settings, registry: Registry, samples: DpSampleStore, ledger, exporter: BundleExporter | None,
                 ring: KeyRing, inbox: Path | None, clock=time.time) -> None:
        self.settings = settings
        self.registry = registry
        self.samples = samples
        self.ledger = ledger
        self.exporter = exporter
        self.ring = ring
        self.inbox = Path(inbox) if inbox is not None else None
        self.clock = clock
        self.counts = {"attached": 0, "rejected": 0, "expired": 0, "swept": 0, "purge_failed": 0, "errors": 0}
        self.notify = None  # (kind, data) → AuditService 가 관제에 알린다(결과 첨부·거부)

    # 상태 -------------------------------------------------------------------------------------------------------------
    def states(self) -> dict[str, dict]:
        return sample_states(self.ledger.dp_rows())

    def _dp(self, **row) -> None:
        self.ledger.append_dp({"ts": round(self.clock(), 3), **{k: v for k, v in row.items() if v is not None}})
        if row.get("event") == "rejected" and self.notify is not None:
            self.notify("rejected", {"sample_id": row.get("sample_id"), "reason": row.get("reason")})

    # 첨부 -------------------------------------------------------------------------------------------------------------
    def attach(self, *, sample_id: str, request_ref: str, dest_id: str, dp_reg_id: str, code: str, result: dict | None = None,
               result_sha256: str | None = None) -> dict:
        entry = self.registry.get(dp_reg_id)
        prior = [r["code"] for r in self.ledger.audit_rows() if r.get("dp_reg_id") == dp_reg_id]
        agg = stats.aggregate(prior + [code], entry.baseline if entry else None, self.settings.window_n)
        r = result or {}
        row = {"request_ref": request_ref, "sample_id": sample_id, "dp_reg_id": dp_reg_id, "dest_id": dest_id, "code": code,
               "trust_mode": r.get("trust_mode", "L"), "proof_sha256": r.get("proof_sha256"), "vk_sha256": r.get("vk_sha256"),
               "verify_exit": r.get("verify_exit"), "prove_sec": r.get("prove_sec"), "verify_sec": r.get("verify_sec"),
               "first_divergence": r.get("first_divergence"), "match_len": r.get("match_len"),
               "baseline_id": r.get("baseline_id") or ((entry.baseline or {}).get("baseline_id") if entry else None),
               "aux_check": r.get("aux_check"), "aggregate": agg, "attached_at": round(self.clock(), 3), "result_sha256": result_sha256}
        found = schema_errors("audit_attachment", row)
        if found:
            raise ValueError(f"감사 첨부 형식: {found[0]}")
        self.ledger.append_audit(row)
        self.counts["attached"] += 1
        self._propose(row, entry)
        if self.notify is not None:
            self.notify("result", {"sample_id": sample_id, "request_ref": request_ref, "dest_id": dest_id, "dp_reg_id": dp_reg_id,
                                   "code": code, "trust_mode": row["trust_mode"]})
        return row

    def _open_proposals(self) -> list[dict]:
        return [r for r in self.ledger.dp_rows(events=("proposal",))]

    def _add_proposal(self, existing: list[dict], kind: str, code: str | None, once: bool, *, dest_id: str, dp_reg_id: str,
                      sample_id: str | None = None, request_ref: str | None = None, reason: str | None = None) -> None:
        """once: 같은 목적지·같은 종류·같은 코드(·사유)의 제안이 이미 있으면 더하지 않는다(집계 경보·점검). A-MDL 은 표본마다."""
        if once and any(p.get("proposal") == kind and p.get("dest_id") == dest_id and p.get("code") == code and p.get("reason") == reason
                        for p in existing):
            return
        pid = f"dpp-{len(existing) + 1:04d}"
        existing.append({"proposal_id": pid, "proposal": kind, "dest_id": dest_id, "code": code, "reason": reason})
        self._dp(event="proposal", proposal_id=pid, proposal=kind, dest_id=dest_id, dp_reg_id=dp_reg_id, sample_id=sample_id,
                 request_ref=request_ref, code=code, reason=reason)

    def _propose(self, row: dict, entry) -> None:
        existing = self._open_proposals()

        def add(kind: str, code: str, once: bool) -> None:
            self._add_proposal(existing, kind, code, once, dest_id=row["dest_id"], dp_reg_id=row["dp_reg_id"], sample_id=row["sample_id"],
                               request_ref=row["request_ref"])

        if row["code"] == "A-MDL":
            add("suspend_destination", "A-MDL", False)
        if (row.get("aggregate") or {}).get("verdict") == "G-ALM":
            add("suspend_destination", "G-ALM", True)
        if row["code"] in ("A-VRF", "A-BND"):
            recent = [r["code"] for r in self.ledger.audit_rows() if r.get("dp_reg_id") == row["dp_reg_id"]][-self.settings.window_n:]
            if recent.count(row["code"]) >= 2:  # A-BND 되풀이: 노드가 메타데이터를 일부러 틀리게 내는지 본다(H-3)
                add("check_prover" if row["code"] == "A-VRF" else "check_node", row["code"], True)

    def missing_meta(self, request_ref: str, dest_id: str, dp_reg_id: str) -> None:
        """등록 모델로 응답했는데 n2sf_gen 이 없었다(no_gen_meta). 같은 목적지 최근 window_n 건(고른 요청 가운데 등록 모델 것:
        표본이 된 것과 메타데이터가 빠진 것)에서 누락이 MISSING_META_ALERT 건 이상이면 노드 점검 제안을 한 번 만든다(H-3)."""
        rows = [r for r in self.ledger.dp_rows() if r.get("dest_id") == dest_id and r.get("dp_reg_id")
                and (r.get("event") == "sampled" or (r.get("event") == "excluded" and r.get("reason") == "no_gen_meta"))]
        recent = rows[-self.settings.window_n:]
        if sum(1 for r in recent if r.get("event") == "excluded") >= MISSING_META_ALERT:
            self._add_proposal(self._open_proposals(), "check_node", None, True, dest_id=dest_id, dp_reg_id=dp_reg_id,
                               request_ref=request_ref, reason="no_gen_meta")

    def _finish(self, sample_id: str) -> bool:
        """평문(봉인 표본)과 outbox 묶음을 지운다. 실패하면 False(대장은 닫힌 채로 두고 쓸어내기가 다시 지운다, H-2)."""
        try:
            self.samples.purge(sample_id)
            if self.exporter is not None:
                self.exporter.remove(sample_id)
        except OSError:
            self.counts["purge_failed"] += 1
            return False
        return True

    def _finish_and_mark(self, sample_id: str, request_ref: str, dest_id: str, dp_reg_id: str, reason: str) -> None:
        if self._finish(sample_id):
            self._dp(event="purged", sample_id=sample_id, request_ref=request_ref, dest_id=dest_id, dp_reg_id=dp_reg_id, reason=reason)

    def bind_failed(self, sample_id: str, request_ref: str, dest_id: str, dp_reg_id: str) -> None:
        """내보내기 결속 실패(A-BND): 첨부하고 평문을 지운다."""
        self.attach(sample_id=sample_id, request_ref=request_ref, dest_id=dest_id, dp_reg_id=dp_reg_id, code="A-BND")
        self._finish_and_mark(sample_id, request_ref, dest_id, dp_reg_id, "A-BND")

    def sweep(self) -> int:
        """대장은 닫혔는데(결과·만료·결속 실패) 봉인 표본이나 outbox 묶음이 남은 것을 지운다. 지운 표본 수.
        대장 행이 아직 없는 표본(고르는 중)은 건드리지 않는다."""
        states = self.states()
        left = set(self.samples.ids())
        if self.exporter is not None and self.exporter.outbox is not None and self.exporter.outbox.is_dir():
            left |= {p.name.split(".")[0] for p in self.exporter.outbox.glob("smp-*.bundle.age*") if SAMPLE_ID.match(p.name.split(".")[0])}
        n = 0
        for sid in sorted(left):
            st = states.get(sid)
            if st is None or st.get("state") not in FINAL_EVENTS:
                continue
            if not self._finish(sid):
                continue
            if not st.get("purged"):
                self._dp(event="purged", sample_id=sid, request_ref=st.get("request_ref"), dest_id=st.get("dest_id"),
                         dp_reg_id=st.get("dp_reg_id"), reason="sweep")
            n += 1
        self.counts["swept"] += n
        return n

    # 반입 -------------------------------------------------------------------------------------------------------------
    def check(self, doc: object) -> tuple[str | None, dict | None]:
        """(거부 사유 또는 None, 표본 상태)."""
        if not isinstance(doc, dict) or schema_errors("audit_result", {k: v for k, v in doc.items() if k != "sig"}):
            return "schema", None
        if not verify_object(self.ring, doc) or (doc.get("sig") or {}).get("key_id") != RESULT_KID:
            return "signature", None
        st = self.states().get(doc["sample_id"])
        if st is None or st.get("state") != "exported":
            return "not_pending", st
        if st.get("request_ref") != doc["request_ref"] or st.get("dp_reg_id") != doc["dp_reg_id"]:
            return "binding", st
        if st.get("bundle_sha256") != doc["bundle_sha256"]:
            return "bundle_sha256", st
        entry = self.registry.get(doc["dp_reg_id"])
        if entry is None or entry.vk_sha256 is None or doc.get("vk_sha256") != entry.vk_sha256:  # 검증 키를 모르면 받지 않는다
            return "vk", st
        if doc["code"] not in TEAMPC_CODES or doc.get("trust_mode") != "L":
            return "code", st
        return None, st

    def import_result(self, doc: dict, result_sha256: str | None = None) -> tuple[bool, str]:
        reason, st = self.check(doc)
        sid = doc.get("sample_id") if isinstance(doc, dict) and isinstance(doc.get("sample_id"), str) and SAMPLE_ID.match(doc["sample_id"]) else None
        if reason is not None:
            self.counts["rejected"] += 1
            self._dp(event="rejected", sample_id=sid, reason=reason, result_sha256=result_sha256)
            return False, reason
        assert st is not None
        self.attach(sample_id=doc["sample_id"], request_ref=st["request_ref"], dest_id=st["dest_id"], dp_reg_id=st["dp_reg_id"],
                    code=doc["code"], result=doc, result_sha256=result_sha256)
        self._dp(event="resulted", sample_id=doc["sample_id"], request_ref=st["request_ref"], dest_id=st["dest_id"], dp_reg_id=st["dp_reg_id"],
                 code=doc["code"], result_sha256=result_sha256)
        self._finish_and_mark(doc["sample_id"], st["request_ref"], st["dest_id"], st["dp_reg_id"], "resulted")
        return True, "attached"

    def poll(self) -> dict:
        """inbox 의 결과 파일을 모두 처리한다. 처리한 파일은 processed/, 거부한 파일은 rejected/ 로 옮긴다."""
        out = {"attached": 0, "rejected": 0}
        if self.inbox is None or not self.inbox.is_dir():
            return out
        manifest = {}
        mpath = self.inbox / MANIFEST
        if mpath.is_file():
            for line in mpath.read_text(encoding="utf-8").splitlines():
                parts = line.split()
                if len(parts) == 2:
                    manifest[parts[1].lstrip("*")] = parts[0]
        for path in sorted(self.inbox.glob("smp-*.result.json")):
            try:
                ok = self._poll_one(path, manifest)
            except Exception:  # 한 파일의 실패가 다른 결과 반입·만료를 막지 않게 한다(H-2). 파일은 남겨 다음 주기에 다시 본다
                self.counts["errors"] += 1
                continue
            out["attached" if ok else "rejected"] += 1
        return out

    def _poll_one(self, path: Path, manifest: dict) -> bool:
        """결과 파일 하나를 반입하거나 거부하고 processed/·rejected/ 로 옮긴다. 붙였으면 True."""
        assert self.inbox is not None
        raw = path.read_bytes()
        digest = sha256_hex(raw)
        if manifest and manifest.get(path.name) != digest:
            ok, reason = False, "manifest"
            self.counts["rejected"] += 1
            self._dp(event="rejected", sample_id=path.name.split(".")[0] if SAMPLE_ID.match(path.name.split(".")[0]) else None,
                     reason=reason, result_sha256=digest)
        else:
            try:
                doc = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                doc = None
            if doc is None:
                ok, reason = False, "json"
                self.counts["rejected"] += 1
                self._dp(event="rejected", reason=reason, result_sha256=digest)
            else:
                ok, reason = self.import_result(doc, digest)
        target = self.inbox / ("processed" if ok else "rejected")
        target.mkdir(exist_ok=True)
        shutil.move(str(path), str(target / path.name))
        return ok

    def expire(self) -> int:
        """보관 기한이 지난 대기 표본: A-EXP 첨부, 평문 삭제. 표본 하나의 실패가 나머지 만료를 막지 않는다(H-2)."""
        now = self.clock()
        n = 0
        for sid, st in self.states().items():
            if st.get("state") not in PENDING_STATES or not st.get("expires_at"):
                continue
            if parse_iso(st["expires_at"]) > now:
                continue
            try:
                self.attach(sample_id=sid, request_ref=st["request_ref"], dest_id=st["dest_id"], dp_reg_id=st["dp_reg_id"], code="A-EXP")
                self._dp(event="expired", sample_id=sid, request_ref=st["request_ref"], dest_id=st["dest_id"], dp_reg_id=st["dp_reg_id"],
                         code="A-EXP")
            except Exception:
                self.counts["errors"] += 1
                continue
            self._finish_and_mark(sid, st["request_ref"], st["dest_id"], st["dp_reg_id"], "A-EXP")
            n += 1
        self.counts["expired"] += n
        return n
