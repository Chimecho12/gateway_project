"""업무 단말 쪽 공통 도구: 요청 만들기와 게이트웨이 호출.

단말은 발급자 열쇠를 갖지 않는다(R2-H1). 토큰은 단말 밖(호스트·관리 쪽 lab.tools.token, 실제로는 Keycloak)에서 받아
환경 변수(N2SF_TOKEN, N2SF_TOKEN_EXPERIMENTER, N2SF_TOKEN_ADMIN, N2SF_TOKEN_ADMIN_AUTHOR) 또는 마운트한 토큰 파일
(N2SF_TOKEN_FILE)로만 넘긴다. 없으면 MissingToken 으로 분명히 끝낸다.
게이트웨이 호출은 단말 인증서(mTLS, lab.terminal.device)로 core 단말 수신(N2SF_TERMINAL_CORE_URL, 기본 8088)에 보낸다.
"""
from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from lab import config
from lab.services.runtime import load_catalog, load_documents
from lab.terminal import device
from lab.store import load_signing_key
from testkit.clients.manifest_client import ManifestClient

ACTION_KO = {"PASS": "전달", "BLOCK": "차단", "HOLD": "보류"}
GRADE_ORDER = {"O": 0, "S": 1, "C": 2}


@dataclass
class Reply:
    http_status: int
    action: str
    codes: list[str]
    grade: str | None
    notices: list[str] = field(default_factory=list)
    explain: list[dict] = field(default_factory=list)
    content: str | None = None
    transport: str | None = None
    evidence_check: str | None = None
    turn_ref: str | None = None
    stages: list[dict] = field(default_factory=list)  # 게이트웨이 단계별 결과(단계 이름·결과·코드, 원문 없음)
    request_ref: str | None = None  # 기관 키 HMAC 참조값
    latency_ms: float | None = None  # 게이트웨이 안 처리 시간
    model_id: str | None = None  # 반입 검증을 통과한 응답의 노드 처리 증거에 적힌 모델 ID
    experimental: bool = False
    label: dict | None = None  # 반입 라벨(FR-VER-09, 요청 등급 상속·하향 금지). PASS 응답만
    template: str | None = None  # 이번 요청의 템플릿 ID
    sdpn: dict | None = None  # SDPN 결정 요약(등급·신뢰도·경로·사유). 원문 없음
    routed_dest: str | None = None  # 실제로 처리한 목적지(ext-ai | int-ai, SDPN 이 내부로 전환할 수 있다)


class MissingToken(RuntimeError):
    """토큰이 없다. 단말은 토큰을 만들 수 없다."""


def access_token(kind: str = "user") -> str:
    """역할별 OIDC 액세스 토큰. 환경 변수, 없으면 토큰 파일. 둘 다 없으면 MissingToken."""
    name = config.TOKEN_ENV[kind]
    value = os.environ.get(name, "").strip()
    if not value and config.TOKEN_FILE:
        try:
            value = str(json.loads(Path(config.TOKEN_FILE).read_text(encoding="utf-8")).get(kind) or "").strip()
        except (OSError, ValueError, AttributeError):
            value = ""
    if not value:
        raise MissingToken(f"{name} 가 없다. 토큰은 단말 밖에서 발급해 넘긴다(호스트: python -m lab.tools.token --role {kind}, "
                           "실제로는 Keycloak). 단말에는 발급자 열쇠가 없다")
    return value


class Terminal:
    def __init__(self, user_id: str = "user-001", *, experimenter: bool = False, token: str | None = None) -> None:
        """token 을 주면 그 토큰을 쓴다(업무 단말 화면이 요청마다 토큰 파일을 다시 읽어 넘긴다). 없으면 환경 변수·토큰 파일."""
        state = config.STATE_DIR
        self.user_id = user_id
        self.experimenter = experimenter
        self.token = token if token is not None else access_token("experimenter" if experimenter else "user")  # 없으면 여기서 끝낸다
        self.documents = load_documents(state)
        self.client = ManifestClient(load_catalog(state), self.documents, load_signing_key(state / "keys" / f"{user_id}.json"))
        self.last_template: str | None = None

    def question(self, text: str, docs: list[str] | tuple[str, ...] = (), declare: str | None = "O", model: str = config.EXT_MODEL,
                 doc_grades: dict[str, str] | None = None, template: str | None = None, slots: dict[str, str] | None = None) -> dict:
        """직접 질문 한 건(자유 입력 + 선택한 자료). template 을 주지 않으면 자료가 있으면 TPL-QA-DOC-01, 없으면 TPL-FREE-01.

        slots 는 템플릿 칸 값(예: TPL-SUMMARY-01 의 length·lang). doc_grades 를 주면 자료마다 그 표지 등급을 신고하고,
        없으면 O 로 신고한다(lab.terminal.ask 의 동작). 판정(등급 계산)은 게이트웨이와 dlp-svc 가 한다. 단말은 신고만 한다."""
        chosen = template or ("TPL-QA-DOC-01" if docs else "TPL-FREE-01")
        builder = self.client.request(chosen, "sess-" + uuid.uuid4().hex[:12], model=model)
        self.last_template = chosen
        for name, value in (slots or {}).items():
            builder.slot(name, value)
        claims = [declare or "O"]
        for doc_id in docs:
            if doc_id not in self.documents:
                raise KeyError(doc_id)
            claimed = (doc_grades or {}).get(doc_id, "O")
            claims.append(claimed)
            builder.document(doc_id, claimed=claimed)
        builder.free_text(text, declare=declare, claimed=declare or "O")
        return builder.build(claimed_grade=max(claims, key=lambda g: GRADE_ORDER.get(g, 0)))

    def send(self, body: dict | bytes, transport: str = "ohttp") -> Reply:
        kwargs = {"content": body} if isinstance(body, (bytes, bytearray)) else {"json": body}
        headers = {"x-n2sf-transport": transport, "authorization": f"Bearer {self.token}"}
        r = device.chat(headers, **kwargs)  # 단말 인증서(mTLS)로 core 8088 에, 단말 ID 헤더는 인증서 신원
        data = r.json()
        n = data.get("n2sf", {})
        content = data["choices"][0]["message"]["content"] if data.get("choices") else None
        stages = [s for s in n.get("stages") or [] if isinstance(s, dict)]
        return Reply(r.status_code, n.get("action", "BLOCK"), n.get("codes", []), n.get("aggregate_grade"), n.get("notices", []), n.get("explain", []),
                     content, n.get("transport"), n.get("evidence_check"), n.get("turn_ref"), stages, n.get("request_ref"), n.get("latency_ms"),
                     n.get("model_id"), bool(n.get("experimental")), n.get("label") if isinstance(n.get("label"), dict) else None,
                     self.last_template, n.get("sdpn") if isinstance(n.get("sdpn"), dict) else None,
                     n.get("routed_dest") if isinstance(n.get("routed_dest"), str) else None)
