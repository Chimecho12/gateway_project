"""서로 다른 VM 채널의 지연·순서·누락을 포함한 전송 대조."""
import pytest

from lab.tools.transfer_watch import LIFETIME, Matcher, describe


def exchange(source="ext", index="1"):
    doc = {"id": "D-1001", "sha": "a" * 64, "bytes": 100}
    tx = index * 32
    req = "b" * 63 + index
    cert = "c" * 63 + index
    node_cert = cert if source == "int" else "d" * 63 + index
    evidence = "e" * 63 + index
    dest = source + "-ai"
    return [
        ("term", dict(kind="send", tx=tx, docs=[doc], messages="a" * 64, requested="ext")),
        (source, dict(kind="receive", cert=node_cert, docs=[doc.copy()], messages="a" * 64)),
        (source, dict(kind="processed", cert=node_cert, evidence=evidence, answer="f" * 64, bytes=70)),
        ("gw", dict(kind="verdict", req=req, cert=cert, evidence=evidence, action="PASS", send="pass",
                    dest=dest, ok=True, grade="O", model="gpt2")),
        ("term", dict(kind="return", tx=tx, req=req, cert=cert, action="PASS", dest=dest, answer="f" * 64, bytes=70)),
    ]


def run(events):
    watcher = Matcher()
    for source, event in events:
        watcher.add(source, event, 1)
    return list(watcher.flush(2)), list(watcher.flush(LIFETIME + 2))


def test_delayed_gateway_and_identical_documents_on_different_routes():
    a, b = exchange(), exchange("int", "2")
    events = [a[0], b[0], b[1], a[1], b[2], b[4], a[2], a[4], a[3], b[3]]
    results, expired = run(events)
    assert [ok for ok, _ in results] == [True, True] and not expired
    assert "node 외부 AI" in results[0][1] and "내부 전환" in results[1][1]
    assert "a" * 64 not in describe(a[0][1])


@pytest.mark.parametrize("index,key,value", [
    (1, "messages", "a" * 63 + "b"), (1, "docs", []), (2, "answer", "0" * 64),
    (2, "bytes", 81), (3, "ok", False), (3, "dest", "int-ai"), (4, "cert", "f" * 64),
])
def test_inconsistent_evidence_never_passes(index, key, value):
    events = exchange()
    events[index][1][key] = value
    results, _ = run(events)
    assert len(results) == 1 and not results[0][0]


def test_internal_route_requires_every_attachment_in_order():
    events = exchange("int")
    docs = [{"id": f"D-{2000 + i}", "sha": str(i) * 64, "bytes": 100 + i} for i in range(4)]
    events[0][1]["docs"] = docs
    events[1][1]["docs"] = docs.copy()
    results, _ = run(events)
    assert results[0][0] and "자료 4건 일치" in results[0][1]
    for incomplete in (docs[:-1], list(reversed(docs)), [*docs[:3], dict(docs[3], sha="0" * 64)]):
        events[1][1]["docs"] = incomplete
        results, _ = run(events)
        assert not results[0][0]


def test_hash_prefix_alone_does_not_match():
    events = exchange()
    events[1][1]["docs"][0]["sha"] = "a" * 63 + "b"
    assert not run(events)[0][0][0]


@pytest.mark.parametrize("missing", [1, 2, 3, 4])
def test_missing_observation_does_not_prove_delivery_or_block(missing):
    events = exchange()
    events.pop(missing)
    immediate, expired = run(events)
    assert not immediate and len(expired) == 1 and expired[0][0] is False


def test_mixed_up_signatures_do_not_match():
    a, b = exchange(), exchange(index="2")
    immediate, expired = run([a[0], b[1], b[2], a[3], a[4]])
    assert not immediate and expired[0][0] is False


def test_pre_send_block_requires_a_sealed_verdict_and_no_returned_answer():
    start, _, _, verdict, end = exchange()
    verdict[1].update(action="BLOCK", grade="C", send="not_reached", ok=False, cert=None, evidence=None, model=None)
    end[1].update(action="BLOCK", cert=None, bytes=0, answer=None)
    results, _ = run([start, verdict, end])
    assert results[0][0] and "송신 단계 미도달" in results[0][1]
    verdict[1]["send"] = "block"
    assert not run([start, verdict, end])[0][0][0]


def test_untrusted_fields_are_not_printed():
    watcher = Matcher()
    with pytest.raises(RuntimeError, match="형식 오류"):
        watcher.add("term", dict(exchange()[0][1], raw="금지된 내용"), 0)
    with pytest.raises(RuntimeError, match="형식 오류"):
        watcher.add("gw", dict(exchange()[3][1], model="\x1b[2J"), 0)
