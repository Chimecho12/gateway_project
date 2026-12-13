"""등급 근거 기준집 시험.

E01~E06: 결정 규칙(법령 정의·공식 표지)과 경보 규칙의 판정
E07~E08: 기준집 승격 시험과 서명
E09~E12: 등급 근거서·확인서·결정성·오분류 등록 자료
"""
from __future__ import annotations

import copy

import pytest

from backend.common.grade import Grade
from backend.dlp.engines.baseline.baseline import BaselineError, load_baseline
from backend.dlp.engines.baseline.rules import ADVISORY, DECISIVE
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import build_world


@pytest.fixture()
def world():
    return build_world()


@pytest.fixture()
def client(world):
    return ManifestClient(world.catalog, world.documents, world.user_keys["user-001"])


def free(client, text, session="sess-e000-0001", model="ext-gpt2"):
    return client.request("TPL-FREE-01", session, model=model).free_text(text).build()


# 결정 규칙 -----------------------------------------------------------------


def test_e01_resident_number_raises_declared_o_to_s_and_blocks(world, client):
    d = world.pipeline.evaluate(free(client, "민원인 850615-2345678 건 회신 문안 작성"))
    assert d.action == "BLOCK"
    assert {"I-EVD", "D-EVD", "B-GRD"} <= set(d.codes)
    assert d.aggregate_grade == Grade.S
    assert "LAW-RRN" in d.audit["evidence"]["decisive_rules"]
    assert "850615-2345678" not in str(d.audit) and "850615-2345678" not in str(d.statement)
    assert any("개인정보 보호법 시행령 제19조" in n for n in d.notices)


def test_e02_invalid_birth_date_is_not_evidence(world, client):
    d = world.pipeline.evaluate(free(client, "관리번호 991399-1234567 정산 일정 안내문 작성"))
    assert d.action == "PASS" and "LAW-RRN" not in d.audit["evidence"]["decisive_rules"]


def test_e03_passport_requires_context(world, client):
    blocked = world.pipeline.evaluate(free(client, "출장자 여권번호 M12345678 기준으로 일정표 작성"))
    assert blocked.action == "BLOCK" and "LAW-PASSPORT" in blocked.audit["evidence"]["decisive_rules"]
    passed = world.pipeline.evaluate(free(client, "장비 모델 M12345678 교체 안내문 작성"))
    assert passed.action == "PASS"


def test_e04_disclosure_marking_maps_ho_to_grade(world, client):
    s = world.pipeline.evaluate(free(client, "아래 공문 요약\n공개 구분: 비공개(제6호)\n민원 처리 결과 보고"))
    assert s.action == "BLOCK" and s.aggregate_grade == Grade.S
    c = world.pipeline.evaluate(free(client, "아래 공문 요약\n비상대비 업무 협조 요청\n안보정책과-77 / 비공개(2)"))
    assert c.action == "BLOCK" and c.aggregate_grade == Grade.C
    hos = [e["ho"] for comp in c.statement["components"] for e in comp["evidence"]]
    assert 2 in hos


def test_e05_structured_marking_is_decisive_but_bare_word_only_holds(world, client):
    marked = world.pipeline.evaluate(free(client, "대외비\n비상대비 자원 배치 계획 요약해 줘"))
    assert marked.action == "BLOCK" and marked.aggregate_grade == Grade.C and "MARK-CLASSIFIED" in marked.audit["evidence"]["decisive_rules"]
    word = world.pipeline.evaluate(free(client, "대외비 문서 관리 방법을 일반론으로 설명해 줘"))
    assert word.action == "HOLD" and word.aggregate_grade == Grade.O and "MARK-WORD" in word.audit["evidence"]["advisory_rules"]


def test_e06_card_number_is_advisory_and_luhn_checked(world, client):
    held = world.pipeline.evaluate(free(client, "결제 카드 4111-1111-1111-1111 로 처리된 건 정리"))
    assert held.action == "HOLD" and "PII-CARD" in held.audit["evidence"]["advisory_rules"]
    ok = world.pipeline.evaluate(free(client, "주문번호 4111-1111-1111-1112 처리 결과 정리"))
    assert ok.action == "PASS"


# 기준집 승격과 서명 -------------------------------------------------------


def test_e07_promotion_test_demotes_candidate_with_open_corpus_hits(world):
    email = world.baseline.get("PII-EMAIL")
    assert email.spec.target_strength == DECISIVE and email.strength == ADVISORY
    assert email.promotion.open_corpus_hits >= 1
    for rid in ("LAW-RRN", "LAW-FRN", "LAW-PASSPORT", "LAW-DRIVER", "MARK-CLASSIFIED", "MARK-DISCLOSURE-LABEL", "MARK-DISCLOSURE-TAIL"):
        r = world.baseline.get(rid)
        assert r.strength == DECISIVE, rid
        assert r.promotion.open_corpus_hits == 0 and r.promotion.positives_detected == r.promotion.positives_total > 0


def test_e08_baseline_tampering_rejected(world):
    forged = copy.deepcopy(world.baseline_doc)
    for item in forged["rules"]:
        if item["spec"]["rule_id"] == "PII-EMAIL":
            item["strength"] = DECISIVE
    with pytest.raises(BaselineError):
        load_baseline(forged, world.baseline_ring)


# 근거서·확인서·결정성 -----------------------------------------------------


def test_e09_certificate_binds_statement(world, client):
    d = world.pipeline.evaluate(client.request("TPL-SUMMARY-01", "sess-e000-0009").slot("length", "3문장").slot("lang", "한국어로").document("D-1001").free_text("일정 위주로").build())
    assert d.action == "PASS"
    ev = d.certificate.cert["dlp"]
    assert ev["engines"]["engine_id"].endswith(world.baseline.baseline_hash[:12])
    assert ev["statement_digest"] == d.audit["evidence"]["statement_digest"]
    kinds = {c["cid"]: c["basis_kind"] for c in d.statement["components"]}
    assert kinds == {"c1": "slot_type", "c2": "slot_type", "c3": "registry", "c4": "author"}


def test_e10_internal_s_destination_accepts_s_evidence(world, client):
    d = world.pipeline.evaluate(free(client, "민원인 850615-2345678 건 처리 이력 요약", model="int-llm"))
    assert d.action == "PASS" and d.aggregate_grade == Grade.S
    assert "LAW-RRN" in d.audit["evidence"]["decisive_rules"] and d.certificate.cert["dlp"]["verdict"] == "PASS"
    assert d.certificate.cert["labels"][0]["rule_ids"] == d.audit["components"][0]["rule_ids"] == ["LAW-RRN"]


def test_e11_statement_is_deterministic(world, client):
    body = free(client, "공개 구분: 비공개(제5호) 표시된 내부 검토 문서 요약")
    a = world.pipeline.evaluate(copy.deepcopy(body))
    b = world.pipeline.evaluate(copy.deepcopy(body))
    assert a.audit["evidence"]["statement_digest"] == b.audit["evidence"]["statement_digest"]


def test_e12_misclassified_registered_document_is_flagged(client):
    extra = {
        "D-1099": {
            "grade": "O",
            "basis": {"law": "공표된 공공데이터", "detail": "오분류 시험 자료"},
            "content": "행사 참가 확인 명단: 참가자 850615-2345678 외 3명.",
        }
    }
    w = build_world(extra_documents=extra)
    c = ManifestClient(w.catalog, w.documents, w.user_keys["user-001"])
    d = w.pipeline.evaluate(c.request("TPL-SUMMARY-01", "sess-e000-0012").slot("length", "3문장").slot("lang", "한국어로").document("D-1099").build())
    assert d.action == "BLOCK" and {"D-REG", "I-EVD", "B-GRD"} <= set(d.codes)
