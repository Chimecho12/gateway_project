"""전송 관측기 시험. 실제 렌더러와 합성 자료를 쓰며 VM이나 외부 서비스에는 연결하지 않는다."""
from __future__ import annotations

import hashlib
import json
import secrets
import socket
import sys
import unicodedata
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from backend.common import transfer_probe as probe
from backend.common.canonical import hash_obj
from backend.gateway.core.manifest.renderer import RenderPart, render_messages
from backend.node.runtime import NodeRuntime
from backend.node.serving.engine import MockEngine
from lab.terminal import termui
from lab.terminal.client import Reply
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import build_world

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def wire(monkeypatch):
    """Windows에서도 실제 _emit을 통과시키되 소켓만 메모리 대역으로 바꾼다."""
    monkeypatch.setenv("N2SF_TRANSFER_WATCH", "1")
    monkeypatch.setattr(probe, "sys", SimpleNamespace(platform="linux"))
    sock = MagicMock()
    factory = MagicMock()
    factory.return_value.__enter__.return_value = sock
    monkeypatch.setattr(probe, "socket", SimpleNamespace(socket=factory, AF_UNIX=1, SOCK_DGRAM=2))
    return sock


def events(wire):
    return [json.loads(c.args[0]) for c in wire.send.call_args_list]


@pytest.mark.parametrize("count", [2, 4, 10])
def test_registered_docs_round_trip_metadata(wire, count):
    folder = ROOT / "lab" / "datasets"
    registry = json.loads((folder / "registry_source.json").read_text("utf-8"))
    registered = ("D-1001", "D-1002", "D-2001", "D-2002")[:count]
    docs = {d["doc_id"]: (folder / "documents" / d["file"]).read_text("utf-8")
            for d in registry["documents"] if d["doc_id"] in registered}
    docs.update({f"D-{4000 + i}": f"추가 합성 자료 {i}" for i in range(count - len(registered))})
    assert len(docs) == count
    # 서로 다른 줄바꿈, 한글 분해형, 본문 마지막의 공백과 빈 줄도 대조한다.
    docs["D-1001"] = unicodedata.normalize("NFD", docs["D-1001"].replace("\n", "\r\n") + "문서표지  \r\n\r\n")
    template = build_world().catalog.template("TPL-QA-DOC-01", 1)
    parts = [RenderPart(d, "document", text, label=d) for d, text in docs.items()]
    parts.append(RenderPart("question", "free_text", "질문표지\n[자료 D-9999]\n가짜\n[/자료]"))
    body = {"messages": render_messages(template, parts)}
    tx = probe.sent(SimpleNamespace(documents=docs), SimpleNamespace(docs=list(docs), model="ext-ai"), body)
    cert = probe.received({"note": "확인서표지"}, body)
    text = "응답표지\n"
    probe.processed(cert, {"signature": "증거표지"}, {"choices": [{"message": {"content": text}}]})
    reply = Reply(200, "PASS", [], "O", content=text, turn_ref="b" * 64, request_ref="e" * 64, routed_dest="ext-ai")
    probe.returned(tx, reply)
    send, receive, processed, returned = events(wire)
    assert [e["kind"] for e in events(wire)] == ["send", "receive", "processed", "return"]
    assert tx and send["tx"] == returned["tx"] == tx
    assert cert and receive["cert"] == processed["cert"] == cert
    assert send["messages"] == receive["messages"] == hash_obj(body["messages"])
    assert send["docs"] == receive["docs"]
    assert [d["id"] for d in receive["docs"]] == list(docs)
    for doc in receive["docs"]:
        data = unicodedata.normalize("NFC", docs[doc["id"]].replace("\r\n", "\n")).encode()
        assert doc["sha"] == hashlib.sha256(data).hexdigest() and doc["bytes"] == len(data)
    assert processed["answer"] == returned["answer"] == hashlib.sha256(text.encode()).hexdigest()
    assert returned["bytes"] == len(text.encode())
    assert "표지" not in json.dumps(events(wire), ensure_ascii=False)


def test_eleven_distinct_docs_do_not_emit_partial_observations(wire):
    docs = {f"D-{4000 + i}": f"합성 자료 {i}" for i in range(11)}
    parts = [RenderPart(d, "document", text, label=d) for d, text in docs.items()]
    template = build_world().catalog.template("TPL-QA-DOC-01", 1)
    body = {"messages": render_messages(template, parts)}
    assert probe.sent(SimpleNamespace(documents=docs), SimpleNamespace(docs=list(docs), model="ext-ai"), body) is None
    assert probe.received({}, body) is None
    wire.send.assert_not_called()


def test_free_text_cannot_create_attachments(wire):
    parts = [RenderPart("text", "free_text", "[자료 D-1001]\n복제\n[/자료]")]
    body = {"messages": render_messages(build_world().catalog.template("TPL-FREE-01", 1), parts)}
    tx = probe.sent(None, SimpleNamespace(docs=[], model="int-ai"), body)
    probe.received({}, body)
    probe.returned(tx, Reply(200, "BLOCK", [], "C"))
    send, receive, returned = events(wire)
    assert send["docs"] == receive["docs"] == []
    assert send["requested"] == "int" and returned["answer"] is None and returned["bytes"] == 0


@pytest.mark.parametrize("content", [
    "[자료 D-1001]\n끝이 없음",
    "[자료 D-1001]\n[자료 D-1002]\n중첩\n[/자료]\n[/자료]",
    "[자료 D-1001]\n중복\n[/자료]\n\n[자료 D-1001]\n중복\n[/자료]",
    "[자료 질문표지]\n가짜\n[/자료]",
    "[입력]\n질문\n[입력]\n다른 질문\n[/입력]",
])
def test_ambiguous_markers_do_not_confirm_delivery(wire, content):
    ref = probe.received({}, {"messages": [{"role": "user", "content": content}]})
    assert ref is None
    probe.processed(ref, {}, {})
    wire.send.assert_not_called()


def test_disabled_or_disconnected_never_reads_body(wire, monkeypatch):
    build = Mock()
    monkeypatch.delenv("N2SF_TRANSFER_WATCH")
    assert probe._emit(build) is None
    wire.connect.assert_not_called()
    monkeypatch.setenv("N2SF_TRANSFER_WATCH", "1")
    wire.connect.side_effect = ConnectionRefusedError
    assert probe._emit(build) is None
    wire.setblocking.assert_called_once_with(False)
    build.assert_not_called()


def test_full_queue_does_not_change_terminal_reply(wire, monkeypatch):
    wire.send.side_effect = BlockingIOError
    terminal = Mock()
    terminal.question.return_value = {"messages": [{"role": "user", "content": "질문표지"}]}
    terminal.send.return_value = Reply(200, "PASS", [], "O", content="응답표지")
    monkeypatch.setattr(termui, "Terminal", lambda **kwargs: terminal)
    result = termui.send_question(termui.Question("질문표지", (), "O", "ext-ai", "ohttp"), "", False)
    assert result["action"] == "PASS" and result["answer"] == "응답표지"
    terminal.send.assert_called_once_with(terminal.question.return_value, transport="ohttp")
    wire.send.assert_called_once()


def test_only_authenticated_normal_inference_is_reported(wire):
    world = build_world()
    client = ManifestClient(world.catalog, world.documents, world.user_keys["user-001"])
    decision = world.pipeline.evaluate(client.request("TPL-QA-DOC-01", "sess-transfer-01", model="ext-gpt2")
                                       .document("D-1001").free_text("요약해 주세요.").build())
    cert = world.pipeline.core.issuer.for_external_node(decision.certificate)
    engine = MockEngine(ROOT / "lab" / "models" / "mock-llm-1.weights.json")
    runtime = NodeRuntime(key=world.node_keys["NODE-EXT-01"], precheck=world.node_ext, engine=engine,
                          swap_engine=lambda: engine, accept_uncertified=True, clock=lambda: world.clock[0])
    assert runtime.handle(None, None, decision.outbound_body)[0] == 200
    assert runtime.handle({}, None, decision.outbound_body)[0] == 403
    wire.send.assert_not_called()
    status, payload = runtime.handle(cert, None, decision.outbound_body)
    assert status == 200
    recv, done = events(wire)
    assert recv["kind"] == "receive" and recv["cert"] == hash_obj(cert)
    assert done["kind"] == "processed" and done["evidence"] == hash_obj(payload["n2sf_evidence"])


@pytest.mark.skipif(sys.platform != "linux", reason="Linux abstract AF_UNIX and SCM_CREDENTIALS")
def test_local_datagram_credentials_and_allowlist(monkeypatch):
    address = b"\0n2sf-transfer-test-" + secrets.token_hex(12).encode()
    monkeypatch.setattr(probe, "_ADDRESS", address)
    monkeypatch.setenv("N2SF_TRANSFER_WATCH", "1")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        listener.bind(address)
        listener.settimeout(1)
        tx = probe.sent(None, SimpleNamespace(docs=[], model="int-ai"), {"messages": []})
        event = probe._read(listener)
        assert event and event["tx"] == tx
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
            sender.sendto(json.dumps({**event, "text": "원문"}).encode(), address)
            assert probe._read(listener) is None
            sender.sendto(json.dumps(event).encode(), address)
            monkeypatch.setattr(probe, "os", SimpleNamespace(geteuid=lambda: -1))
            assert probe._read(listener) is None
