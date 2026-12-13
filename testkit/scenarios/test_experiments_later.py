"""발표 뒤 실험 모사(FR-LAB-09·11·12, FR-TST-05 의 AT02·AT03·O03·LK01·AN02~AN05).

  EL01  합성 기관 5곳 자료: 기관당 공개 30·S 원문 20, 고정 시드면 같은 글, 기관마다 용어·문서번호 체계가 다름
  EL02  분석기: TF-IDF + 로지스틱 회귀가 기관 공개 자료를 가려냄, AUC 계산(동점 0.5), Wilson 끝값
  EL03  기관 B 송신기: 같은 공용 경계 키로 외부용 확인서를 실은 캡슐을 노드가 열고 사전 확인을 통과, 기관 식별 필드 0
  EL04  위반 구성(AN02·AN04·AN05)은 축소 실행에서도 a·AUC ≈ 1, N = 1 은 a = 1 로 충족
  EL05  확정 미탐: 원문 그대로는 dlp-svc 가 막고(외부로 안 나감), 결과 집계에 글이 없다
  EL06  기준 문서·상수 대조, 결과 JSON 에 금지 칸 없음, 발표 전 결과 키·시드 그대로
"""
from __future__ import annotations

import json
import random
from pathlib import Path

from backend.common.grade import Grade
from backend.common.observation import inst_fields
from backend.common.signing import KeyRing, SigningKey
from backend.node.precheck import NodePrecheck
from lab.config import SHARED_BOUNDARY_KID
from lab.datasets import institutions as ds
from lab.tools.orgb_sender import XCERT_DEST_ID, InstitutionSender
from testkit.observation import analyzers as an
from testkit.observation import criteria, later, report
from testkit.observation.stats import wilson

ROOT = Path(__file__).resolve().parents[2]


def test_el01_synthetic_institutions_are_fixed_and_distinct():
    a, b = ds.generate(), ds.generate()
    assert a == b and sorted(a) == ["A", "B", "C", "D", "E"]
    for k, d in a.items():
        assert len(d["public"]) == ds.PUBLIC_PER_INST == 30 and len(d["secret"]) == ds.SECRET_PER_INST == 20
        p = ds.profile(k)
        assert any(t in " ".join(d["public"]) for t in p.terms) and all(any(dept in s for dept in p.depts) for s in d["secret"][:4])
    assert ds.generate(1) != a
    kinds = [kind for kind, _ in ds.variants(a["A"]["secret"][0], ds.profile("A"), random.Random(1))]
    assert kinds == ["exact", "renumber", "synonym", "reorder", "gist"]
    assert len(ds.digest(a["A"]["public"])) == 64


def test_el02_analyzers_tfidf_logreg_auc_and_wilson_edges():
    data = ds.generate()
    keys = list(data)
    texts = [t for k in keys for t in data[k]["public"][:20]]
    model = an.ContentAnalyzer(7).fit(texts, [k for k in keys for _ in range(20)])
    held = [(k, t) for k in keys for t in data[k]["public"][20:]]
    acc = sum(max(model.predict_proba(t).items(), key=lambda kv: kv[1])[0] == k for k, t in held) / len(held)
    assert acc >= 0.9  # 기관마다 분야 용어가 달라 공개 자료끼리는 잘 가려진다
    assert an.auc([0.9, 0.8], [0.1, 0.2]) == 1.0 and an.auc([0.5], [0.5]) == 0.5 and an.auc([0.1], [0.9]) == 0.0
    assert wilson(60, 60)[1] == 1.0 and wilson(0, 60)[0] == 0.0
    meta = an.MetadataAnalyzer().fit([an.metadata_features(100, 1.0, 1), an.metadata_features(900, 3.0, 2)], ["A", "B"])
    assert meta.predict_proba(an.metadata_features(100, 1.0, 1))["A"] > 0.5
    join = an.RelayJoin([(10.0, "198.51.100.20"), (20.0, "198.51.100.21")], {"198.51.100.20": "A", "198.51.100.21": "B"})
    assert an.decide(join.predict_proba(19.9, ["A", "B"]), random.Random(1)) == "B"


def test_el03_orgb_sender_uses_shared_boundary_key_and_reveals_no_institution_field():
    rng = random.Random(3)
    clock = later.Clock(1796342400)
    shared = SigningKey.generate(SHARED_BOUNDARY_KID)
    a = InstitutionSender.create("inst-A", shared, rng, clock, 1)
    b = InstitutionSender.create("inst-B", shared, rng, clock, 2)
    node = later.NodeSide()
    precheck = NodePrecheck(XCERT_DEST_ID, Grade.O, KeyRing([shared.verify_key()]), clock=clock, external=True)
    for sender in (a, b):
        enc, meta = sender.request("회의록 형식을 알려 주세요.", node.config(), "s1")
        headers, content, extra = node.open(enc)
        assert content == "회의록 형식을 알려 주세요." and meta["size"] == len(enc)
        assert precheck.check(extra["cert"], None, {"model": "lab-model", "messages": [{"role": "user", "content": content}]}).ok
        assert inst_fields(extra["cert"], [k for k, _ in headers]) == []
        assert extra["cert"].get("boundary_kid", SHARED_BOUNDARY_KID) == SHARED_BOUNDARY_KID
    enc, _ = a.request("둘째", node.config(), "s1", chain=True)  # AN02 위반 구성은 연쇄 헤더를 드러낸다
    assert "x-prev-cert" in dict(node.open(enc)[0])


def test_el04_violation_configs_restore_attribution_in_a_reduced_run():
    d = later.run(train=8, test=12, measure_dlp=False)
    c = d["configs"]
    for name in ("AN02", "AN03", "AN04", "AN05"):
        assert c[name]["verdict"] == "met", (name, c[name])
    assert c["AN04"]["accuracy"] == 1.0 and c["AN02"]["auc"] >= 0.99
    assert c["AT03"]["by_n"]["1"]["accuracy"] == 1.0 and c["AT03"]["by_n"]["1"]["verdict"] == "met"
    assert "AT02" not in c and d["lab11"] is None
    assert report.forbidden_keys(d) == []


def test_el05_confirmed_misses_come_only_from_the_real_dlp_judge():
    data = ds.generate()
    small = {"A": {"public": data["A"]["public"], "secret": data["A"]["secret"][:4]}}
    misses, l11 = later.confirmed_misses(small, criteria.SEED)
    assert l11["variants"] == 20 and l11["by_kind"]["exact"]["passed"] == 0  # 등록된 S 원문 그대로는 나가지 않는다
    assert l11["confirmed_misses"] == len(misses) and all(k == "A" for k, _, _ in misses)
    assert report.forbidden_keys(l11) == [] and not any(t in json.dumps(l11, ensure_ascii=False) for t in small["A"]["secret"])


def test_el06_criteria_doc_results_and_previous_keys():
    text = (ROOT / "docs" / "observation" / "criteria.md").read_text(encoding="utf-8")
    assert f"고정일: {criteria.LATER_FIXED_AT}" in text and "N = 5(A~E" in text
    for name, (_kind, expect, criterion) in criteria.LATER_CRITERIA.items():
        row = f"| {name} |"
        assert row in text and expect in text and criterion.replace("|", "\\|") in text, name
    assert criteria.SEED == 20261207 and criteria.EDITION == 2
    res = json.loads((ROOT / "docs" / "observation" / "fr_tst_05_later.json").read_text(encoding="utf-8"))
    assert res["seed"] == criteria.SEED and res["fixed_at"] == criteria.LATER_FIXED_AT and report.forbidden_keys(res) == []
    assert set(res["configs"]) == {"O03", "AT03", "AT02", "LK01", "AN02", "AN03", "AN04", "AN05"}
    assert res["lab11"]["variants"] == 500 and 0 < res["lab11"]["f"] < 1
    prev = json.loads((ROOT / "docs" / "observation" / "fr_tst_05.json").read_text(encoding="utf-8"))
    assert set(prev["configs"]) == {"H", "O0", "AN01", "O1", "O2"} and prev["seed"] == 20261207 and prev["later"] == criteria.LATER
