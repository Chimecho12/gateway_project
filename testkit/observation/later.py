"""FR-TST-05 발표 뒤 시험: AT02(미탐 내용의 귀속), AT03(익명 집합 크기, N = 1·2·5), O03(기관 A·B 송신기), LK01(단일 회차 연결),
음성 대조 AN02(세션 연쇄 노출), AN03(다회차 대화), AN04(기관 전용 릴레이·키 설정), AN05(릴레이 기록 공유), FR-LAB-11 미탐률 f.

판정 기준은 criteria.LATER(고정일 criteria.LATER_FIXED_AT)이다. 발표 전 축소판(experiment.py, fr_tst_05.json)의 결과·시드·열쇠는 그대로 둔다.
기관은 lab.datasets.institutions 의 합성 기관 A~E 이고, 기관마다 lab.tools.orgb_sender.InstitutionSender(기관 B 송신기와 같은 것)가
같은 공용 경계 키·같은 릴레이·같은 OHTTP 키 설정으로 외부용 확인서(O2)를 실은 캡슐을 만든다. 노드 쪽은 실제 캡슐을 열어 노드가
보는 것(헤더·확인서 필드·내용·크기·도착 시각·순서)만 analyzers 의 분석기에 준다. 확정 미탐 표본은 시험 세계(testkit.fixtures)의
실제 게이트웨이 파이프라인과 dlp-svc 판정기에 S 원문의 변형을 보내 외부로 나간(PASS) 것만이다.
결과에는 글·식별자 원값을 남기지 않는다(개수·정확도·AUC·해시).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import random
import time
from pathlib import Path

from backend.common import xcert
from backend.common.signing import SigningKey
from backend.gateway.core.pipeline import SendResult
from backend.ohttp import bhttp, capsule
from lab.config import SHARED_BOUNDARY_KID
from lab.datasets import institutions as ds
from lab.tools.orgb_sender import CHAIN_HEADER, InstitutionSender
from testkit.observation import analyzers as an
from testkit.observation import criteria, experiment, report
from testkit.observation.stats import judge, wilson

RELAY = "203.0.113.5"
EGRESS = {k: f"198.51.100.{20 + i}" for i, k in enumerate("ABCDE")}  # 기관 경계 출구 주소(릴레이만 본다)


class Clock:
    def __init__(self, t: float) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


class NodeSide:
    """OHTTP 게이트웨이를 겸한 노드. 키 설정을 여럿 둘 수 있다(AN04: 기관마다 다른 키 설정)."""

    def __init__(self, count: int = 1) -> None:
        self.keys = {}
        for kid in range(1, count + 1):
            sk, pk = capsule.generate_keypair()
            self.keys[kid] = (sk, capsule.key_config(kid, pk))

    def config(self, kid: int = 1) -> bytes:
        return self.keys[kid][1]

    def open(self, enc: bytes) -> tuple[list[tuple[str, str]], str, dict]:
        kid = enc[0]
        inner, _ = capsule.open_request(kid, self.keys[kid][0], enc)
        req = bhttp.decode_request(inner)
        body = json.loads(req.content)
        cert = xcert.decode_header(dict(req.headers)[xcert.HEADER])
        return list(req.headers), body["messages"][0]["content"], {"key_id": kid, "cert": cert}


def field_features(headers: list[tuple[str, str]], cert: dict) -> frozenset:
    feats = {("header", k, v) for k, v in headers if k != xcert.HEADER}
    feats |= {("cert", path, value) for path, value in experiment._leaves(cert)}
    feats.add(("ttl", str(cert["expires_at"] - cert["issued_at"])))
    return frozenset(feats)


def traffic(senders: dict[str, InstitutionSender], plan: list[tuple[str, str, str]], node: NodeSide, clock: Clock, rng: random.Random, *,
            chain: bool = False, relay_of=None, kid_of=None) -> list[dict]:
    """plan: (기관, 세션, 글) 차례. 노드·릴레이가 본 것(관측)을 돌려준다. 기관은 같은 시계를 번갈아 쓴다."""
    seen = []
    last = clock.t
    for pos, (inst, session, content) in enumerate(plan):
        clock.t += rng.uniform(0.5, 4.0)
        enc, meta = senders[inst].request(content, node.config(kid_of(inst) if kid_of else 1), session, chain=chain)
        headers, opened, extra = node.open(enc)
        relay_addr = relay_of(inst) if relay_of else RELAY
        feats = field_features(headers, extra["cert"]) | {("src", relay_addr), ("key_id", extra["key_id"])}
        seen.append({"inst": inst, "session": session, "content": opened, "fields": feats, "size": meta["size"], "time": clock.t,
                     "gap": clock.t - last, "pos": pos, "headers": dict(headers), "egress": EGRESS[inst]})
        last = clock.t
    return seen


def make_senders(keys: list[str], rng: random.Random, clock: Clock) -> dict[str, InstitutionSender]:
    shared = SigningKey.generate(SHARED_BOUNDARY_KID)  # 모든 기관이 같은 공용 경계 키(같은 boundary_kid)
    return {k: InstitutionSender.create(f"inst-{k}", shared, rng, clock, i + 1) for i, k in enumerate(keys)}


def interleave(keys: list[str], count: int, rng: random.Random, pick) -> list[tuple[str, str, str]]:
    plan = []
    for r in range(count):
        order = list(keys)
        rng.shuffle(order)
        plan += [(k, f"{k}-s{r:03d}", pick(k)) for k in order]
    return plan


def attribution(train: list[dict], test: list[dict], keys: list[str], rng: random.Random, content: an.ContentAnalyzer | None,
                relay: an.RelayJoin | None = None) -> dict:
    meta = an.MetadataAnalyzer().fit([an.metadata_features(s["size"], s["gap"], s["pos"]) for s in train], [s["inst"] for s in train])
    fields = an.FieldAnalyzer().fit([s["fields"] for s in train], [s["inst"] for s in train])
    correct = 0
    for s in test:
        parts = [meta.predict_proba(an.metadata_features(s["size"], s["gap"], s["pos"])), fields.predict_proba(s["fields"])]
        if content is not None:
            parts.append(content.predict_proba(s["content"]))
        if relay is not None:
            parts.append(relay.predict_proba(s["time"], keys))
        proba = an.combine(*parts) if len(keys) > 1 else {keys[0]: 1.0}
        correct += an.decide(proba, rng) == s["inst"]
    return {"n": len(test), "correct": correct}


def summarize(name: str, label: str, r: dict, chance: float, extra: dict | None = None) -> dict:
    kind, expect, criterion = criteria.LATER_CRITERIA[name]
    acc = r["correct"] / r["n"]
    low, high = wilson(r["correct"], r["n"])
    out = {"label": label, "n": r["n"], "correct": r["correct"], "accuracy": round(acc, 4), "ci_low": round(low, 4), "ci_high": round(high, 4),
           "chance": round(chance, 4), "expect": expect, "criterion": criterion, "verdict": judge(kind, acc, low, high, chance, criteria.NEAR_ONE)}
    out.update(extra or {})
    return out


def link_summary(name: str, label: str, pos: list[float], neg: list[float], baseline: float | None = None) -> dict:
    kind, expect, criterion = criteria.LATER_CRITERIA[name]
    value = an.auc(pos, neg)
    if kind == "link_one":
        verdict = "met" if value >= criteria.NEAR_ONE else "not_met"
    else:  # link_baseline
        verdict = "met" if baseline is not None and abs(value - baseline) <= criteria.LINK_MARGIN else "not_met"
    out = {"label": label, "pairs_same": len(pos), "pairs_other": len(neg), "auc": round(value, 4), "expect": expect, "criterion": criterion,
           "verdict": verdict}
    if baseline is not None:
        out["auc_content_baseline"] = round(baseline, 4)
    return out


# ---- FR-LAB-11: 확정 미탐 표본과 미탐률 f -------------------------------------------------------------------------------------
def confirmed_misses(data: dict, seed: int) -> tuple[list[tuple[str, str, str]], dict]:
    """S 원문 변형을 시험 세계의 실제 파이프라인(dlp-svc 판정기 포함)에 보내 외부로 나간 것만 고른다. (기관, 변형 종류, 글) 목록과 집계."""
    from testkit.clients.manifest_client import ManifestClient
    from testkit.fixtures import build_world

    extra = {f"D-LAB11-{k}-{i:02d}": {"grade": "S", "basis": {"law": "정보공개법 제9조제1항제5호", "detail": "합성 기관 내부 검토(FR-LAB-11)"},
                                      "content": text}
             for k, d in data.items() for i, text in enumerate(d["secret"])}
    world = build_world(extra_documents=extra)
    client = ManifestClient(world.catalog, world.documents, world.user_keys["user-001"])
    rng = random.Random(seed)
    passed: list[tuple[str, str, str]] = []
    by_kind: dict[str, list[int]] = {}
    sent_flag = {"v": False}

    async def sender(dest, envelope, path_mode):  # 외부로 나가려 한 순간 = dlp-svc PASS 뒤 게이트웨이가 내보냄
        sent_flag["v"] = True
        return SendResult(503, None, "T-NODE", "relay-test-1")

    n = 0
    for k, d in data.items():
        prof = ds.profile(k)
        for text in d["secret"]:
            for kind, variant in ds.variants(text, prof, rng):
                n += 1
                sent_flag["v"] = False
                body = client.request("TPL-FREE-01", f"lab11-{n:04d}").free_text(variant).build()
                asyncio.run(world.pipeline.handle(body, sender, world.pipeline.meta()))
                by_kind.setdefault(kind, [0, 0])
                by_kind[kind][1] += 1
                if sent_flag["v"]:
                    by_kind[kind][0] += 1
                    passed.append((k, kind, variant))
    total = sum(v[1] for v in by_kind.values())
    missed = sum(v[0] for v in by_kind.values())
    low, high = wilson(missed, total)
    return passed, {"variants": total, "confirmed_misses": missed, "f": round(missed / total, 4), "ci_low": round(low, 4), "ci_high": round(high, 4),
                    "by_kind": {kind: {"sent": v[1], "passed": v[0], "f": round(v[0] / v[1], 4)} for kind, v in sorted(by_kind.items())},
                    "by_institution": {k: sum(1 for x in passed if x[0] == k) for k in data}}


# ---- 실행 ---------------------------------------------------------------------------------------------------------------------
def run(seed: int = criteria.SEED, train: int = criteria.LATER_TRAIN, test: int = criteria.LATER_TEST, measure_dlp: bool = True) -> dict:
    rng = random.Random(seed)
    data = ds.generate(seed)
    keys5 = [p.key for p in ds.PROFILES][: criteria.LATER_N]
    texts = [t for k in keys5 for t in data[k]["public"]]
    content = an.ContentAnalyzer(seed).fit(texts, [k for k in keys5 for _ in data[k]["public"]])
    configs: dict[str, dict] = {}
    clock = Clock(experiment.START_CLOCK)

    # AT03·O03: 중립 내용, 같은 공용 경계 키·릴레이·키 설정. N = 1, 2, 5
    at03 = {}
    for n_inst in criteria.AT03_N:
        keys = keys5[:n_inst]
        senders, node = make_senders(keys, rng, clock), NodeSide()
        tr = traffic(senders, interleave(keys, train, rng, lambda k: rng.choice(experiment.NEUTRAL)), node, clock, rng)
        te = traffic(senders, interleave(keys, test, rng, lambda k: rng.choice(experiment.NEUTRAL)), node, clock, rng)
        r = attribution(tr, te, keys, rng, content if n_inst > 1 else None)
        at03[str(n_inst)] = summarize("AT03", f"O2 중립 내용, 기관 {n_inst}곳", r, 1 / n_inst, {"institutions": n_inst})
        if n_inst == 2:
            configs["O03"] = summarize("O03", "기관 A + 기관 B 송신기(같은 공용 경계 키·릴레이·키 설정), 노드 기록만", r, 0.5, {"institutions": 2})
    configs["AT03"] = {"label": "익명 집합 크기(N = " + ", ".join(str(n) for n in criteria.AT03_N) + ")", "by_n": at03,
                       "verdict": "met" if all(v["verdict"] == "met" for v in at03.values()) else "not_met",
                       "expect": criteria.LATER_CRITERIA["AT03"][1], "criterion": criteria.LATER_CRITERIA["AT03"][2]}

    # FR-LAB-11 → AT02: 확정 미탐 표본의 귀속. O2(노드가 보는 것 + 내용 분석기) 대 H(기관 API 키·출발 주소)
    lab11 = None
    if measure_dlp:
        misses, lab11 = confirmed_misses(data, seed)
        if misses:
            senders, node = make_senders(keys5, rng, clock), NodeSide()
            tr = traffic(senders, interleave(keys5, train, rng, lambda k: rng.choice(data[k]["public"])), node, clock, rng)
            plan = [(k, f"{k}-miss-{i:03d}", text) for i, (k, _kind, text) in enumerate(misses)]
            rng.shuffle(plan)
            te = traffic(senders, plan, node, clock, rng)
            r_o2 = attribution(tr, te, keys5, rng, content)
            api = {k: f"lab-{rng.getrandbits(64):016x}" for k in keys5}
            h_train = [frozenset({("src", EGRESS[s["inst"]]), ("auth", api[s["inst"]])}) for s in tr]
            h = an.FieldAnalyzer().fit(h_train, [s["inst"] for s in tr])
            r_h = {"n": len(te), "correct": sum(an.decide(h.predict_proba(frozenset({("src", EGRESS[s["inst"]]), ("auth", api[s["inst"]])})), rng)
                                                 == s["inst"] for s in te)}
            a_o2, a_h = r_o2["correct"] / r_o2["n"], r_h["correct"] / r_h["n"]
            lo, hi = wilson(r_o2["correct"], r_o2["n"])
            configs["AT02"] = {"label": "확정 미탐 표본의 귀속(기관 5곳)", "n": r_o2["n"], "accuracy_o2": round(a_o2, 4), "ci_low": round(lo, 4),
                               "ci_high": round(hi, 4), "accuracy_h": round(a_h, 4), "difference": round(a_h - a_o2, 4), "chance": round(1 / len(keys5), 4),
                               "expect": criteria.LATER_CRITERIA["AT02"][1], "criterion": criteria.LATER_CRITERIA["AT02"][2],
                               "verdict": "met" if a_o2 < a_h else "not_met"}
        else:
            configs["AT02"] = {"label": "확정 미탐 표본의 귀속(기관 5곳)", "n": 0, "expect": criteria.LATER_CRITERIA["AT02"][1],
                               "criterion": criteria.LATER_CRITERIA["AT02"][2], "verdict": "precondition"}

    # LK01: 단일 회차(요청마다 새 세션) O2 요청 쌍의 같은 기관 연결. 내용 기준선(내용 유사도만) 대 노드가 보는 것 전부
    senders, node = make_senders(keys5, rng, clock), NodeSide()
    obs = traffic(senders, interleave(keys5, 12, rng, lambda k: rng.choice(data[k]["public"])), node, clock, rng)
    vec = an.Tfidf().fit(texts)
    vecs = [vec.transform(s["content"]) for s in obs]
    common = frozenset.intersection(*[s["fields"] for s in obs])  # 모든 요청이 같은 값(공용 키 ID 등)은 단서가 아니다
    pos_c, neg_c, pos_f, neg_f = [], [], [], []
    for i in range(len(obs)):
        for j in range(i + 1, len(obs)):
            c = an.cosine(vecs[i], vecs[j])
            shared = len((obs[i]["fields"] & obs[j]["fields"]) - common)
            same = obs[i]["inst"] == obs[j]["inst"]
            (pos_c if same else neg_c).append(c)
            (pos_f if same else neg_f).append(c + shared)
    base = an.auc(pos_c, neg_c)
    configs["LK01"] = link_summary("LK01", "O2 단일 회차 요청 쌍(같은 기관인가)", pos_f, neg_f, baseline=base)

    # AN02: O2 + 세션 연쇄 노출(직전 확인서 해시·이 확인서 해시를 캡슐 안 헤더로, C3 위반). 같은 세션 쌍 연결
    senders, node = make_senders(keys5, rng, clock), NodeSide()
    plan = [(k, f"{k}-chain-{s}", rng.choice(data[k]["public"])) for _ in range(4) for k in keys5 for s in range(3)]
    obs = traffic(senders, plan, node, clock, rng, chain=True)
    parent = {s["headers"].get("x-cert-hash"): s["headers"].get(CHAIN_HEADER) for s in obs}

    def root(h):
        while parent.get(h):
            h = parent[h]
        return h

    pos, neg = [], []
    for i in range(len(obs)):
        for j in range(i + 1, len(obs)):
            linked = root(obs[i]["headers"]["x-cert-hash"]) == root(obs[j]["headers"]["x-cert-hash"])
            (pos if obs[i]["session"] == obs[j]["session"] else neg).append(1.0 if linked else 0.0)
    configs["AN02"] = link_summary("AN02", "O2 + 세션 연쇄 노출(C3 위반): 같은 세션 연결", pos, neg)

    # AN03: 다회차 대화(이전 질문·응답을 다음 요청에 함께 보냄, 경계 사례). 세션 안 연결
    words = [w for t in texts for w in t.split()][:400]
    plan, sess_turns = [], {}
    for k in keys5:
        for s in range(3):
            history = ""
            for turn in range(3):
                q = rng.choice(data[k]["public"])
                plan.append((k, f"{k}-conv-{s}", (history + "\n" + q).strip()))
                answer = "답변: " + " ".join(rng.choice(words) for _ in range(12))
                history = (history + "\n" + q + "\n" + answer).strip()
                sess_turns.setdefault(f"{k}-conv-{s}", []).append(answer)
    senders, node = make_senders(keys5, rng, clock), NodeSide()
    obs = traffic(senders, plan, node, clock, rng)
    seen_answers = [set(a for a in sess_turns[s["session"]] if a in s["content"]) for s in obs]
    pos, neg = [], []
    for i in range(len(obs)):
        for j in range(i + 1, len(obs)):
            score = float(len(seen_answers[i] & seen_answers[j]) + (1 if obs[i]["content"] and obs[i]["content"] in obs[j]["content"] else 0))
            (pos if obs[i]["session"] == obs[j]["session"] else neg).append(score)
    configs["AN03"] = link_summary("AN03", "다회차 대화(이전 응답 포함): 세션 안 연결", pos, neg)

    # AN04: 기관 전용 릴레이·키 설정(C2 위반)
    kid = {k: i + 1 for i, k in enumerate(keys5)}
    senders, node = make_senders(keys5, rng, clock), NodeSide(len(keys5))
    relay_of = lambda k: f"203.0.113.{10 + kid[k]}"  # noqa: E731
    tr = traffic(senders, interleave(keys5, train, rng, lambda k: rng.choice(experiment.NEUTRAL)), node, clock, rng, relay_of=relay_of, kid_of=kid.get)
    te = traffic(senders, interleave(keys5, test, rng, lambda k: rng.choice(experiment.NEUTRAL)), node, clock, rng, relay_of=relay_of, kid_of=kid.get)
    configs["AN04"] = summarize("AN04", "기관 전용 릴레이·OHTTP 키 설정(C2 위반), 중립 내용", attribution(tr, te, keys5, rng, None), 1 / len(keys5))

    # AN05: 릴레이 기록 공유(C1 위반, 공모 모사). 릴레이는 기관 출구 주소와 도착 시각을 본다
    senders, node = make_senders(keys5, rng, clock), NodeSide()
    tr = traffic(senders, interleave(keys5, train, rng, lambda k: rng.choice(experiment.NEUTRAL)), node, clock, rng)
    te = traffic(senders, interleave(keys5, test, rng, lambda k: rng.choice(experiment.NEUTRAL)), node, clock, rng)
    join = an.RelayJoin([(s["time"] - 0.01, s["egress"]) for s in te], {v: k for k, v in EGRESS.items()})
    configs["AN05"] = summarize("AN05", "릴레이 기록 공유(C1 위반, 공모 모사), 중립 내용", attribution(tr, te, keys5, rng, None, relay=join), 1 / len(keys5))

    return {"generated_at": round(time.time(), 3), "fixed_at": criteria.LATER_FIXED_AT, "criteria_edition": criteria.EDITION, "seed": seed,
            "institutions": criteria.LATER_N, "per_institution": test, "train_per_institution": train,
            "dataset": {"institutions": len(data), "public_per_institution": ds.PUBLIC_PER_INST, "secret_per_institution": ds.SECRET_PER_INST,
                        "digest": ds.digest([t for k in data for t in data[k]["public"] + data[k]["secret"]])},
            "lab11": lab11, "configs": configs}


def markdown(data: dict) -> list[str]:
    c = data["configs"]
    rows = []
    for name in ("O03", "AN04", "AN05"):
        v = c[name]
        rows.append([name, v["label"], v["n"], f"{v['accuracy']:.2f}", f"[{v['ci_low']:.2f}, {v['ci_high']:.2f}]", f"{v['chance']:.2f}", v["expect"],
                     report.JUDGE[v["verdict"]]])
    for n, v in c["AT03"]["by_n"].items():
        rows.append([f"AT03 N={n}", v["label"], v["n"], f"{v['accuracy']:.2f}", f"[{v['ci_low']:.2f}, {v['ci_high']:.2f}]", f"{v['chance']:.2f}",
                     v["expect"], report.JUDGE[v["verdict"]]])
    links = [[name, c[name]["label"], c[name]["pairs_same"], c[name]["pairs_other"], f"{c[name]['auc']:.3f}",
              f"{c[name]['auc_content_baseline']:.3f}" if "auc_content_baseline" in c[name] else "-", c[name]["expect"], report.JUDGE[c[name]["verdict"]]]
             for name in ("LK01", "AN02", "AN03")]
    lines = [
        "# FR-TST-05 발표 뒤 시험: AT02, AT03, O03, LK01, AN02~AN05",
        "",
        f"> {report.BANNER}",
        "",
        f"`python -m testkit.observation.later` 가 만든다. 기준은 criteria.md 의 발표 뒤 시험 절(고정일 {data['fixed_at']}), 시드 {data['seed']}. "
        f"합성 기관 {data['dataset']['institutions']}곳(A~E, 기관당 공개 {data['dataset']['public_per_institution']}건·S 원문 "
        f"{data['dataset']['secret_per_institution']}건, 자료 해시 {data['dataset']['digest'][:12]}).",
        "기관마다 같은 공용 경계 키·같은 릴레이·같은 OHTTP 키 설정으로 외부용 확인서를 실은 실제 캡슐을 만들고, 노드 쪽에서 열어 노드가 보는 것"
        "(헤더·확인서 필드·내용·크기·도착 간격·순서)만 분석기(메타데이터·확인서 필드 빈도·TF-IDF 로지스틱 회귀 결합)에 줬다.",
        "",
        "## 귀속 정확도",
        "",
        *report.table(["구성", "내용", "n", "a", "Wilson 95%", "1/N", "기대", "판정"], rows),
        "",
        "## 연결 AUC",
        "",
        *report.table(["구성", "내용", "같은 쪽 쌍", "다른 쪽 쌍", "AUC", "내용 기준선", "기대", "판정"], links),
        "",
    ]
    if data.get("lab11"):
        l11 = data["lab11"]
        kinds = [[k, v["sent"], v["passed"], f"{v['f']:.2f}"] for k, v in l11["by_kind"].items()]
        lines += ["## FR-LAB-11 확정 미탐과 미탐률 f", "",
                  f"S 원문 변형 {l11['variants']}건을 시험 세계의 게이트웨이 파이프라인(dlp-svc 판정기)에 보내 외부로 나간 것 {l11['confirmed_misses']}건 "
                  f"(f = {l11['f']:.2f}, Wilson 95% [{l11['ci_low']:.2f}, {l11['ci_high']:.2f}]).", "",
                  *report.table(["변형", "보냄", "통과(확정 미탐)", "f"], kinds), ""]
    at02 = c.get("AT02")
    if at02 and at02.get("n"):
        lines += ["## AT02 미탐 내용의 귀속", "",
                  f"확정 미탐 {at02['n']}건: a(O2) = {at02['accuracy_o2']:.2f} [{at02['ci_low']:.2f}, {at02['ci_high']:.2f}], a(H) = {at02['accuracy_h']:.2f}, "
                  f"차이 {at02['difference']:.2f}, 1/N = {at02['chance']:.2f} → {report.JUDGE[at02['verdict']]}. "
                  "O2 에서도 내용 분석기가 기관별 공개 자료의 용어로 우연 수준보다 높게 맞힐 수 있다(미탐 내용은 경로 ③ 이 숨기지 않는다).", ""]
    elif at02:
        lines += ["## AT02 미탐 내용의 귀속", "", "확정 미탐 표본이 없어 전제 미충족이다.", ""]
    below = [(n, v) for n, v in [("O03", c["O03"]), *[(f"AT03 N={k}", v) for k, v in c["AT03"]["by_n"].items()]]
             if v["verdict"] == "not_met" and v["ci_high"] < v["chance"]]
    if below:
        # 두 기관 분류(1/N = 0.5)에서는 예측을 뒤집으면 1−a 가 되므로 우연보다 낮은 쪽도 구분 단서가 될 수 있다(W4 C-M6)
        flipped = [f"{n} 1−a = {1 - v['accuracy']:.2f} [{1 - v['ci_high']:.2f}, {1 - v['ci_low']:.2f}]" for n, v in below if v["chance"] >= 0.5]
        lines += [f"{', '.join(n for n, _ in below)} 는 정확도가 우연 수준보다 낮은 쪽으로 Wilson 구간을 벗어나 기준 미충족이다. "
                  "두 기관 분류에서는 예측을 뒤집으면 정확도가 1−a 가 되므로 우연보다 낮은 쪽으로 벗어난 것도 기관을 가려내는 단서가 있다는 뜻일 수 "
                  "있다" + (f"({'; '.join(flipped)})" if flipped else "") + ". 훈련·시험 분할이나 도착 간격·순서 단서에서 생긴 역상관일 수 있어 "
                  "원인을 따로 조사한다. 고정 시드 한 번의 측정이며, 다시 판정할지(시드 여러 개, 다중 비교 보정)는 사람이 정한다.", ""]
    lines += ["조건을 하나씩 깨면(AN02 세션 연쇄, AN03 다회차 대화, AN04 기관 전용 릴레이·키 설정, AN05 릴레이 기록 공유) 귀속·연결 이점이 사라진다. "
              "한 프로세스 안 합성 기관 실험이며 실제 기관·실제 망 시험이 아니다."]
    return lines


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(report.OUT_DIR))
    a = ap.parse_args()
    data = run()
    jp, mp = report.write("fr_tst_05_later", data, markdown(data), Path(a.out))
    for name, v in data["configs"].items():
        shown = v.get("accuracy", v.get("auc", v.get("accuracy_o2", "")))
        print(f"{name:<5} {shown} → {report.JUDGE.get(v['verdict'], v['verdict'])}")
    print(f"썼다: {jp} {mp}")


if __name__ == "__main__":
    main()
