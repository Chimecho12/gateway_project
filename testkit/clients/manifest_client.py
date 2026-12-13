"""시험용 클라이언트.

업무 단말 앱이 하는 일을 흉내 낸다. 매니페스트를 만들고, 게이트웨이와 같은 재조립기로 messages를 만들며,
자유 입력에는 작성자 선언을 서명해 붙인다. 공격 시나리오를 위해 표지 낮추기·문장 끼워 넣기 옵션을 둔다.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field

from backend.catalog.store import CatalogStore
from backend.common.canonical import hash_text
from backend.common.signing import SigningKey
from backend.common.text import normalize_content
from backend.common.declaration import declaration_payload
from backend.gateway.core.labels.registry import RegistryStore
from backend.gateway.core.manifest.renderer import RenderPart, render_messages

DEFAULT_ATTESTATION = {"O": "ATT-O-01", "S": "ATT-S-01", "C": "ATT-C-01"}


@dataclass
class HistoryTurn:
    turn_ref: str
    rendered_user: str
    response_text: str


@dataclass
class RequestBuilder:
    catalog: CatalogStore
    documents: dict[str, str]
    user_key: SigningKey | None
    template_id: str
    version: int
    session_id: str
    model: str
    request_id: str
    mark_portions: bool = True
    _components: list[dict] = field(default_factory=list)
    _parts: list[RenderPart] = field(default_factory=list)

    def _cid(self) -> str:
        return f"c{len(self._components) + 1}"

    def slot(self, name: str, value: str, claimed: str = "O") -> "RequestBuilder":
        cid = self._cid()
        self._components.append({"cid": cid, "kind": "slot", "name": name, "value": value, "claimed_grade": claimed})
        self._parts.append(RenderPart(cid=cid, kind="slot", content=value, slot_name=name))
        return self

    def document(self, doc_id: str, claimed: str = "O") -> "RequestBuilder":
        cid = self._cid()
        content = self.documents[doc_id]
        self._components.append(
            {"cid": cid, "kind": "document", "doc_id": doc_id, "content_sha256": RegistryStore.content_hash(content), "claimed_grade": claimed}
        )
        self._parts.append(RenderPart(cid=cid, kind="document", content=content, label=doc_id))
        return self

    def rag_chunk(self, doc_id: str, start: int, end: int, claimed: str = "O") -> "RequestBuilder":
        cid = self._cid()
        chunk = normalize_content(self.documents[doc_id])[start:end]
        self._components.append(
            {"cid": cid, "kind": "rag_chunk", "doc_id": doc_id, "start": start, "end": end, "chunk_sha256": hash_text(chunk), "claimed_grade": claimed}
        )
        self._parts.append(RenderPart(cid=cid, kind="rag_chunk", content=chunk, label=doc_id))
        return self

    def history(self, turn: HistoryTurn, claimed: str = "O") -> "RequestBuilder":
        cid = self._cid()
        self._components.append(
            {"cid": cid, "kind": "history", "turn_ref": turn.turn_ref, "response_sha256": hash_text(turn.response_text), "claimed_grade": claimed}
        )
        self._parts.append(RenderPart(cid=cid, kind="history", history_user=turn.rendered_user, history_assistant=turn.response_text))
        return self

    def free_text(self, text: str, declare: str | None = "O", claimed: str | None = None, attestation: str | None = None, sign_text: str | None = None) -> "RequestBuilder":
        """declare=None이면 선언 없이 보낸다. sign_text를 주면 다른 본문에 서명한 선언을 붙인다(선언 옮겨 붙이기 공격)."""
        cid = self._cid()
        comp: dict = {"cid": cid, "kind": "free_text", "text": text, "claimed_grade": claimed or (declare or "O")}
        if declare is not None and self.user_key is not None:
            att = attestation or DEFAULT_ATTESTATION[declare]
            payload = declaration_payload(
                request_id=self.request_id,
                cid=cid,
                text=sign_text if sign_text is not None else text,
                declared_grade=declare,
                attestation=att,
                declarant_id=self.user_key.key_id,
            )
            comp["declaration"] = {
                "declared_grade": declare,
                "attestation": att,
                "declarant_id": self.user_key.key_id,
                "signature": self.user_key.sign(payload),
            }
        self._components.append(comp)
        self._parts.append(RenderPart(cid=cid, kind="free_text", content=text))
        return self

    def build(self, claimed_grade: str = "O", extra_user_text: str = "", **params) -> dict:
        template = self.catalog.template(self.template_id, self.version)
        if template is None:
            raise ValueError("카탈로그에 없는 템플릿")
        messages = render_messages(template, self._parts, self.mark_portions)
        if extra_user_text:
            messages[-1] = {"role": "user", "content": messages[-1]["content"] + extra_user_text}
        manifest = {
            "manifest_version": "1",
            "request_id": self.request_id,
            "session": {"session_id": self.session_id},
            "template": {"template_id": self.template_id, "version": self.version},
            "components": self._components,
            "claimed_grade": claimed_grade,
            "render_options": {"mark_portions": self.mark_portions},
        }
        return {"model": self.model, "messages": messages, **params, "n2sf_manifest": manifest}


class ManifestClient:
    def __init__(self, catalog: CatalogStore, documents: dict[str, str], user_key: SigningKey | None) -> None:
        self._catalog = catalog
        self._documents = documents
        self._user_key = user_key

    def request(self, template_id: str, session_id: str, model: str = "ext-gpt2", version: int = 1, mark_portions: bool = True) -> RequestBuilder:
        return RequestBuilder(
            catalog=self._catalog,
            documents=self._documents,
            user_key=self._user_key,
            template_id=template_id,
            version=version,
            session_id=session_id,
            model=model,
            request_id=str(uuid.uuid4()),
            mark_portions=mark_portions,
        )
