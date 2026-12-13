"""라벨 읽기(LabelReader).

게이트웨이는 구성요소의 본문과 라벨을 읽어 dlp-svc 에 넘길 뿐, 등급을 정하지 않는다(FR-CHK-02).
  슬롯       : 서명된 카탈로그의 슬롯 형식과 그 등급 라벨
  자료·RAG   : 서명된 등급 등록부 항목(본문은 등록 저장소에서 직접 꺼낸다. 클라이언트 사본을 믿지 않는다)
  이전 대화  : 응답 원장(확인서 해시로 찾는다)
  자유 입력  : 작성자 선언(서명 검증 결과를 sig_ok 로 넘긴다)
  세션       : 세션 하한(응답 원장 라벨의 누적)
본문을 확보하지 못한 구성요소는 available=false 로 넘기고 판단은 dlp-svc 가 한다(UNLABELED -> B-UNR).
템플릿이 없거나 슬롯이 형식에 맞지 않으면 형식 단계의 B-SCH 다.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from backend.catalog.models import TemplateEntry
from backend.catalog.store import CatalogStore
from backend.common.canonical import hash_obj, hash_text
from backend.common.declaration import ATTESTATIONS, declaration_payload
from backend.common.grade import Grade
from backend.common.signing import KeyRing
from backend.common.text import normalize_content

from ..manifest.renderer import RenderPart
from .registry import RegistryStore
from .session import ResponseLedger, SessionStore

KIND_TARGET = {"free_text": "free_text", "slot": "slot", "document": "attachment_rag", "rag_chunk": "attachment_rag", "history": "history"}


@dataclass(frozen=True)
class ReadComponent:
    cid: str
    kind: str
    claimed: Grade
    available: bool
    label_source: str  # slot_type | registry | ledger | author | none
    label_grade: Grade | None
    sig_ok: bool
    basis_ref: dict
    part: RenderPart | None = None
    doc_id: str | None = None
    notes: tuple[str, ...] = ()

    @property
    def target(self) -> str:
        return KIND_TARGET[self.kind]

    def texts(self) -> list[str]:
        p = self.part
        if p is None:
            return []
        if self.kind == "history":
            return [p.history_user or "", p.history_assistant or ""]
        return [p.content] if p.content else []

    def basis_hash(self, basis_kind: str) -> str:
        return hash_obj({"kind": basis_kind, "ref": self.basis_ref})

    def to_dlp(self) -> dict:
        return {
            "cid": self.cid,
            "kind": self.kind,
            "target": self.target,
            "available": self.available,
            "texts": self.texts(),
            "doc_id": self.doc_id,
            "claimed_grade": str(self.claimed),
            "label": {"source": self.label_source, "grade": str(self.label_grade) if self.label_grade is not None else None, "sig_ok": self.sig_ok},
            "notes": list(self.notes),
        }


@dataclass
class Reading:
    template: TemplateEntry | None
    components: list[ReadComponent] = field(default_factory=list)
    session_floor: Grade = Grade.O
    schema_errors: list[str] = field(default_factory=list)

    @property
    def unresolved(self) -> list[str]:
        return [c.cid for c in self.components if not c.available]

    def parts(self) -> list[RenderPart]:
        return [c.part for c in self.components if c.part is not None]


class LabelReader:
    def __init__(self, catalog: CatalogStore, registry: RegistryStore, sessions: SessionStore, ledger: ResponseLedger, user_keys: KeyRing) -> None:
        self._catalog = catalog
        self._registry = registry
        self._sessions = sessions
        self._ledger = ledger
        self._user_keys = user_keys

    def read(self, manifest: dict) -> Reading:
        tpl_ref = manifest["template"]
        template = self._catalog.template(tpl_ref["template_id"], tpl_ref["version"])
        reading = Reading(template=template)
        if template is None:
            reading.schema_errors.append("카탈로그에 없는 템플릿")
            return reading
        session_id = manifest["session"]["session_id"]
        reading.session_floor = self._sessions.floor(session_id)
        request_id = manifest["request_id"]
        seen: set[str] = set()
        for comp in manifest["components"]:
            kind = comp["kind"]
            if kind == "slot":
                read = self._slot(comp, template, seen, reading)
            elif kind == "document":
                read = self._document(comp)
            elif kind == "rag_chunk":
                read = self._rag(comp)
            elif kind == "history":
                read = self._history(comp, session_id)
            elif kind == "free_text":
                read = self._free_text(comp, request_id)
            else:  # 스키마가 막지만 방어적으로 둔다
                reading.schema_errors.append("알 수 없는 구성요소")
                read = None
            if read is not None:
                reading.components.append(read)
        return reading

    @staticmethod
    def _claimed(comp: dict) -> Grade:
        return Grade.parse(comp["claimed_grade"])

    def _unavailable(self, comp: dict, source: str) -> ReadComponent:
        return ReadComponent(comp["cid"], comp["kind"], self._claimed(comp), False, source, None, False, {"reason": "내용 확보 불가"}, doc_id=comp.get("doc_id"))

    def _slot(self, comp: dict, template: TemplateEntry, seen: set[str], reading: Reading) -> ReadComponent | None:
        name = comp["name"]
        spec = next((s for s in template.slots if s.name == name), None)
        if spec is None or name in seen:
            reading.schema_errors.append("슬롯 오류")
            return None
        seen.add(name)
        slot_type = self._catalog.slot_type(spec.type_id)
        if slot_type is None or not slot_type.validate(comp["value"]):
            reading.schema_errors.append("슬롯 값 형식 위반")
            return None
        part = RenderPart(cid=comp["cid"], kind="slot", content=comp["value"], slot_name=name)
        ref = {"type_id": slot_type.type_id, "entry_hash": slot_type.entry_hash}
        return ReadComponent(comp["cid"], "slot", self._claimed(comp), True, "slot_type", slot_type.grade, True, ref, part)

    def _document(self, comp: dict) -> ReadComponent:
        found = self._registry.get(comp["doc_id"])
        if found is None or found[0].content_sha256 != comp["content_sha256"]:
            return self._unavailable(comp, "registry")
        entry, content = found
        part = RenderPart(cid=comp["cid"], kind="document", content=content, label=entry.doc_id)
        ref = {"doc_id": entry.doc_id, "entry_hash": entry.entry_hash}
        return ReadComponent(comp["cid"], "document", self._claimed(comp), True, "registry", entry.grade, True, ref, part, entry.doc_id)

    def _rag(self, comp: dict) -> ReadComponent:
        found = self._registry.get(comp["doc_id"])
        start, end = comp["start"], comp["end"]
        if found is None or not 0 <= start < end <= len(found[1]):
            return self._unavailable(comp, "registry")
        entry, content = found
        chunk = content[start:end]
        if hash_text(normalize_content(chunk)) != comp["chunk_sha256"]:
            return self._unavailable(comp, "registry")
        part = RenderPart(cid=comp["cid"], kind="rag_chunk", content=chunk, label=entry.doc_id)
        ref = {"doc_id": entry.doc_id, "entry_hash": entry.entry_hash, "start": start, "end": end}
        return ReadComponent(comp["cid"], "rag_chunk", self._claimed(comp), True, "registry", entry.grade, True, ref, part, entry.doc_id)

    def _history(self, comp: dict, session_id: str) -> ReadComponent:
        entry = self._ledger.get(comp["turn_ref"])
        if entry is None or entry.response_sha256 != comp["response_sha256"]:
            return self._unavailable(comp, "ledger")
        notes = ("OTHER_SESSION",) if entry.session_key != self._sessions.session_key(session_id) else ()
        part = RenderPart(cid=comp["cid"], kind="history", history_user=entry.rendered_user, history_assistant=entry.response_text)
        return ReadComponent(comp["cid"], "history", self._claimed(comp), True, "ledger", entry.grade, True, {"turn_ref": entry.turn_ref}, part, notes=notes)

    def _free_text(self, comp: dict, request_id: str) -> ReadComponent:
        text = comp["text"]
        part = RenderPart(cid=comp["cid"], kind="free_text", content=text)
        decl = comp.get("declaration")
        claimed = self._claimed(comp)
        if decl is None:
            return ReadComponent(comp["cid"], "free_text", claimed, True, "none", None, False, {"reason": "선언 없음"}, part)
        declared = Grade.parse(decl["declared_grade"])
        att = ATTESTATIONS.get(decl["attestation"])
        payload = declaration_payload(
            request_id=request_id,
            cid=comp["cid"],
            text=text,
            declared_grade=decl["declared_grade"],
            attestation=decl["attestation"],
            declarant_id=decl["declarant_id"],
        )
        if att is None or att.grade != declared or not self._user_keys.verify(decl["declarant_id"], payload, decl["signature"]):
            return ReadComponent(comp["cid"], "free_text", claimed, True, "author", declared, False, {"reason": "선언 검증 실패"}, part)
        ref = {"declarant_id": decl["declarant_id"], "attestation": att.code, "payload_sha256": hash_text(payload.decode("utf-8"))}
        return ReadComponent(comp["cid"], "free_text", claimed, True, "author", declared, True, ref, part)
