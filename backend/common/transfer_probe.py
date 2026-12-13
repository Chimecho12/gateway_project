"""실습 VM에서만 쓰는 단말·노드 대조용 관측기. 원문은 보내거나 기록하지 않는다.

N2SF_TRANSFER_WATCH=1인 실습 컨테이너에서 같은 UID로 python -u -m backend.common.transfer_probe
로 실행한다. 표준 입력이 닫히면 소켓과 함께 사라진다. 관측 누락은 전송 실패의 증거가 아니다.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import select
import socket
import struct
import sys
import time

from .attachments import MAX_REGISTERED_DOCS
from .binding import certificate_hash
from .canonical import hash_obj, sha256_hex
from .text import normalize_content

_ADDRESS = b"\x00n2sf-transfer-v1"
_CRED = struct.Struct("3i")  # Linux SCM_CREDENTIALS: pid, uid, gid
_DIGEST = re.compile(r"[0-9a-f]{64}")
_DOC_ID = re.compile(r"D-[0-9]{1,12}")
_DOC = re.compile(r"^\[자료 (D-[0-9]{1,12})\]\n(.*?)\n\[/자료\]$", re.M | re.S)


def _doc(doc_id: str, text: str) -> dict:
    data = text.encode("utf-8")
    return {"id": doc_id, "bytes": len(data), "sha": sha256_hex(data)}


def _received_docs(messages: list[dict]) -> list[dict]:
    """renderer._doc_block의 표지 사이만 읽는다. 본문의 마지막 줄바꿈도 해시에 포함한다."""
    user = messages[-1]
    if user["role"] != "user":
        raise ValueError
    content = user["content"]
    prefix, sep, rest = content.partition("[입력]\n")
    if sep and (not rest.endswith("\n[/입력]") or "[입력]" in rest):
        raise ValueError
    if "[입력]" in prefix or "[/입력]" in prefix:
        raise ValueError
    if prefix.count("[자료") > MAX_REGISTERED_DOCS:
        raise ValueError
    docs = []
    end = 0
    for match in _DOC.finditer(prefix):
        if docs and prefix[end:match.start()] != "\n\n":
            raise ValueError
        docs.append(_doc(match[1], match[2]))
        end = match.end()
    if prefix.count("[자료") != len(docs) or prefix.count("[/자료") != len(docs):
        raise ValueError  # 표지 누락·중첩을 자료 없음으로 오판하지 않는다
    return docs


def _answer(text: str | None) -> dict:
    if text is None:
        return {"answer": None, "bytes": 0}
    data = text.encode("utf-8")
    return {"answer": sha256_hex(data), "bytes": len(data)}


# 같은 UID의 다른 프로세스가 보낸 데이터라도 예상한 필드와 값만 출력한다.
def _valid(event: dict) -> bool:
    kind = event["kind"]
    fields = {
        "send": {"tx", "messages", "docs", "requested"},
        "return": {"tx", "cert", "req", "action", "dest", "answer", "bytes"},
        "receive": {"cert", "messages", "docs"},
        "processed": {"cert", "evidence", "answer", "bytes"},
    }
    if set(event) != fields[kind] | {"kind"}:
        return False
    if "tx" in event and not re.fullmatch(r"[0-9a-f]{32}", event["tx"]):
        return False
    if kind == "send" and event["requested"] not in ("ext", "int"):
        return False
    if kind == "return" and (event["action"] not in ("PASS", "BLOCK", "HOLD")
                             or event["dest"] not in (None, "ext-ai", "int-ai")):
        return False
    for key in ("messages", "cert", "req", "evidence", "answer"):
        if key in event and not (kind == "return" and event[key] is None) and not _DIGEST.fullmatch(event[key]):
            return False
    if "bytes" in event and not (type(event["bytes"]) is int and 0 <= event["bytes"] < 2**31):
        return False
    if "docs" in event:
        docs = event["docs"]
        if not isinstance(docs, list) or len(docs) > MAX_REGISTERED_DOCS or len({d["id"] for d in docs}) != len(docs):
            return False
        for d in docs:
            if not (set(d) == {"id", "bytes", "sha"} and _DOC_ID.fullmatch(d["id"]) and _DIGEST.fullmatch(d["sha"])
                    and type(d["bytes"]) is int and 0 <= d["bytes"] < 2**31):
                return False
    return True


def _emit(build) -> str | None:
    # 수집기가 없으면 본문 접근·직렬화·해시 계산 없이 끝낸다. 큐가 가득 차도 본 요청을 지연시키지 않는다.
    try:
        if sys.platform != "linux" or os.getenv("N2SF_TRANSFER_WATCH") != "1":
            return None
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.connect(_ADDRESS)
            event = build()
            if _valid(event):
                sock.send(json.dumps(event).encode("ascii"))
                return event.get("tx") or event.get("cert")
    except Exception:
        pass
    return None


def sent(terminal, question, body: dict) -> str | None:
    return _emit(lambda: {
        "kind": "send", "tx": secrets.token_hex(16), "messages": hash_obj(body["messages"]),
        "docs": [_doc(d, normalize_content(terminal.documents[d])) for d in question.docs],
        "requested": {"ext-ai": "ext", "int-ai": "int"}[question.model],
    })


def returned(tx: str | None, reply) -> None:
    if tx:
        _emit(lambda: {
            "kind": "return", "tx": tx, "cert": reply.turn_ref, "req": reply.request_ref,
            "action": reply.action, "dest": reply.routed_dest, **_answer(reply.content),
        })


def received(cert: dict, body: dict) -> str | None:
    return _emit(lambda: {
        "kind": "receive", "cert": certificate_hash(cert), "messages": hash_obj(body["messages"]),
        "docs": _received_docs(body["messages"]),
    })


def processed(cert_hash: str | None, evidence: dict, payload: dict) -> None:
    if cert_hash:
        _emit(lambda: {
            "kind": "processed", "cert": cert_hash, "evidence": hash_obj(evidence),
            **_answer(payload["choices"][0]["message"]["content"]),
        })


def _read(sock: socket.socket) -> dict | None:
    try:
        data, controls, flags, _ = sock.recvmsg(4096, socket.CMSG_SPACE(_CRED.size))
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            return None
        for level, kind, value in controls:
            if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS and _CRED.unpack(value)[1] == os.geteuid():
                event = json.loads(data)
                return event if _valid(event) else None
    except Exception:
        pass
    return None


def main() -> None:
    if sys.platform != "linux" or os.getenv("N2SF_TRANSFER_WATCH") != "1":
        raise SystemExit("Linux lab with N2SF_TRANSFER_WATCH=1 required")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        sock.bind(_ADDRESS)
        sock.setblocking(False)
        print('{"kind":"ready"}', flush=True)
        ping = time.monotonic() + 5
        while True:
            ready, _, _ = select.select([0, sock], [], [], max(0, ping - time.monotonic()))
            if 0 in ready and not os.read(0, 1024):
                return
            if sock in ready:
                event = _read(sock)
                if event is not None:
                    print(json.dumps(event, separators=(",", ":")), flush=True)
            if time.monotonic() >= ping:
                print('{"kind":"ping"}', flush=True)
                ping = time.monotonic() + 5


if __name__ == "__main__":
    main()
