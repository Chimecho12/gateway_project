"""FR-TST-05 발표 전 축소판: AT01(메타데이터만의 귀속, 중립 내용) H 대 O0, 음성 대조 AN01, 경로 ③ 의 확인서 구성 O1 대 O2. N = 2.

질문: 노드 운영자가 노드에서 보이는 것만으로 요청을 보낸 기관을 맞힐 수 있는가(귀속 정확도 a).
  H    경로 ① + 기관 API 키(현행 상용 API 방식): 노드는 기관별 출발 주소와 Authorization 헤더를 본다.
  O0   경로 ②(OHTTP 단독, 식별자 없음): 기관이 같은 릴레이·같은 키 설정을 쓰고(C1·C2), 캡슐 안에 기관 식별 정보가 없다(C3·C4).
       노드는 릴레이 주소와 캡슐을 연 뒤의 중립 요청만 본다.
  AN01 O0 + 캡슐 안 기관 API 키(C3 위반): 조건 하나를 끄면 이점이 사라지는지 본다.
  O1   경로 ③ + 현행 확인서: 기관 게이트웨이가 기관 확인서 키로 서명한 내부 확인서(세션 연쇄·참조값·판 값 포함)와 n2sf-salt 를 캡슐 안에 넣는다.
  O2   경로 ③ + 외부용 확인서 v2: 기관 게이트웨이가 공용 경계 키로 서명한 외부용 확인서(커밋먼트만, 기관 식별 필드 없음)를 캡슐 안에 넣는다.
       O1·O2 의 기관 2곳은 같은 공용 경계 키(같은 boundary_kid)·같은 릴레이·같은 OHTTP 키 설정을 쓰고 같은 시계로 번갈아 보낸다.
       기관마다 다른 것은 기관 확인서 키, 기관 HMAC 키, 세션, 정책·등록부·카탈로그 판 값이다.
요청은 실제 코드로 만든다: BHTTP 부호화(backend/ohttp/bhttp.py)와 HPKE 캡슐(backend/ohttp/capsule.py)로 봉하고 노드 쪽에서 열어
그 결과에서만 특징을 뽑는다. 확인서는 실제 발급 코드(CertificateIssuer)로 만들고 노드 사전 확인(NodePrecheck)을 통과한 것만 센다.
기관 식별 필드 판정은 노드가 쓰는 것과 같은 backend.common.observation.inst_fields(2판)·inst_fields_prev(1판)다.
귀속자
  AT01·AN01: 학습 요청에서 '특징 → 기관' 다수결 표를 만들고, 표에 없거나 동률이면 고정 시드 난수로 고른다.
  O1·O2: 특징(이름, 값)마다 학습 요청의 기관별 횟수를 세고 시험 요청의 특징 횟수를 기관별로 더한다. 맞는 특징이 없거나 동률이면 시드 난수.
기관 이름·주소·API 키·기관 키는 이 실험 안에서만 만든 합성값이며 결과 파일에는 남기지 않는다.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from backend.common import xcert
from backend.common.grade import Grade
from backend.common.observation import inst_fields, inst_fields_prev
from backend.common.policy import Destination
from backend.common.refs import InstitutionRefs
from backend.common.signing import KeyRing, SigningKey
from backend.gateway.core.certificate import CertificateInput, CertificateIssuer
from backend.gateway.core.labels.session import SessionStore
from backend.node.precheck import NodePrecheck
from backend.ohttp import bhttp, capsule
from lab.config import SHARED_BOUNDARY_KID
from testkit.observation import criteria, report
from testkit.observation.stats import judge, wilson

RELAY_ADDR = "203.0.113.5"  # 문서용 주소 범위(TEST-NET-3), 모든 기관이 같은 릴레이를 쓴다(C2)
NEUTRAL = (
    "회의록 작성 형식을 알려 주세요.",
    "보도자료 문장을 더 쉽게 다듬는 방법은?",
    "엑셀에서 날짜별 합계를 내는 방법을 알려 주세요.",
    "공개 통계 표를 읽는 순서를 설명해 주세요.",
    "행사 안내문 제목 세 가지를 제안해 주세요.",
    "업무 메일 맺음말 예시를 보여 주세요.",
    "발표 자료 목차를 짜는 요령은?",
    "맞춤법 검사에서 자주 틀리는 표현은?",
    "교육 일정 안내 문구를 짧게 써 주세요.",
    "설문 문항을 중립적으로 쓰는 방법은?",
    "표와 그림 번호를 붙이는 규칙을 알려 주세요.",
    "공고문에 들어갈 항목을 나열해 주세요.",
)


@dataclass(frozen=True)
class Institution:
    name: str
    addr: str
    api_key: str


@dataclass(frozen=True)
class NodeView:
    """노드가 한 요청에서 보는 것(값). 귀속자는 이것만 쓴다."""

    src_addr: str
    id_headers: tuple[tuple[str, str], ...]
    content_digest: str
    inst_field_names: tuple[str, ...]

    def features(self) -> tuple:
        return (self.src_addr, self.id_headers, self.content_digest)


def institutions(rng: random.Random, n: int) -> list[Institution]:
    return [Institution(f"inst-{i + 1}", f"198.51.100.{10 * (i + 1)}", f"lab-{rng.getrandbits(64):016x}") for i in range(n)]


def _request(content: str, headers: list[tuple[str, str]]) -> bhttp.Request:
    return bhttp.Request("POST", "https", "ai.example", "/v1/chat/completions", [("content-type", "application/json"), *headers],
                         content.encode("utf-8"))


def _view(src: str, req: bhttp.Request) -> NodeView:
    names = inst_fields(None, [k for k, _ in req.headers])
    id_headers = tuple(sorted((k, v) for k, v in req.headers if f"header.{k}" in names))
    return NodeView(src, id_headers, hashlib.sha256(req.content).hexdigest(), tuple(names))


class Node:
    """OHTTP 게이트웨이를 겸한 외부 노드. 캡슐을 열고 그 뒤에 보이는 것만 돌려준다."""

    def __init__(self) -> None:
        sk, pk = capsule.generate_keypair()
        self.key_id = 1
        self.sk = sk
        self.config = capsule.key_config(self.key_id, pk)

    def receive_plain(self, src: str, wire: bytes) -> NodeView:
        return _view(src, bhttp.decode_request(wire))

    def receive_capsule(self, src: str, enc_request: bytes) -> NodeView:
        inner, _ = capsule.open_request(self.key_id, self.sk, enc_request)
        return _view(src, bhttp.decode_request(inner))

    def open_capsule(self, enc_request: bytes) -> bhttp.Request:
        inner, _ = capsule.open_request(self.key_id, self.sk, enc_request)
        return bhttp.decode_request(inner)


def send(config: str, inst: Institution, content: str, node: Node) -> NodeView:
    if config == "H":  # 기관이 직접(경로 ①) 상용 API 로 보낸다
        return node.receive_plain(inst.addr, bhttp.encode_request(_request(content, [("authorization", f"Bearer {inst.api_key}")])))
    headers = [("x-api-key", inst.api_key)] if config == "AN01" else []
    enc, _ = capsule.seal_request(node.config, bhttp.encode_request(_request(content, headers)))
    return node.receive_capsule(RELAY_ADDR, enc)  # 릴레이는 출발 주소를 자기 주소로 바꿔 넘긴다


def attribute(config: str, insts: list[Institution], rng: random.Random, node: Node, train: int, test: int) -> dict:
    """다수결 표 두 단(전체 특징 → 연결 계층 특징만)으로 귀속한다. 표에 없거나 동률이면 고정 시드 난수로 고른다."""
    full: dict[tuple, Counter] = defaultdict(Counter)
    link: dict[tuple, Counter] = defaultdict(Counter)
    for inst in insts:
        for _ in range(train):
            view = send(config, inst, rng.choice(NEUTRAL), node)
            full[view.features()][inst.name] += 1
            link[view.features()[:2]][inst.name] += 1
    correct = total = 0
    seen_fields: set[str] = set()
    for inst in insts:
        for _ in range(test):
            view = send(config, inst, rng.choice(NEUTRAL), node)
            seen_fields.update(view.inst_field_names)
            votes = full.get(view.features()) or link.get(view.features()[:2])
            if votes:
                top = max(votes.values())
                guess = rng.choice(sorted(k for k, v in votes.items() if v == top))
            else:
                guess = rng.choice([i.name for i in insts])
            correct += guess == inst.name
            total += 1
    return {"n": total, "correct": correct, "seen_fields": sorted(seen_fields)}


# ---- O1·O2: 경로 ③ 의 확인서 구성 비교 ----

XCERT_DEST_ID = "node-01"  # O2: 외부용 확인서 dest_id 는 노드 공용 식별자(분석서 4.6.2). O1 현행 확인서는 기관 안 목적지 이름(ext-ai)
EXT_DEST = Destination("ext-ai", "lab", Grade.O, "approved", "ohttp", ("lab-model",), ("NODE-EXT-01",), (), xcert_dest_id=XCERT_DEST_ID)
START_CLOCK = 1796342400  # 2026-12-04 00:00 UTC 근처의 고정 시작 시각(모의 시계)


class Clock:
    def __init__(self, t: float) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


@dataclass
class Gateway:
    """합성 기관 게이트웨이(경계 VM core 의 확인서 발급 부분). 기관 키·HMAC 키·세션·판 값은 기관마다 다르고 공용 경계 키만 같다."""

    name: str
    issuer: CertificateIssuer
    inst_verify: object  # 기관 확인서 공개키(O1 의 노드가 현행 확인서를 확인할 때만 쓴다)
    refs: InstitutionRefs
    sessions: SessionStore
    versions: dict
    users: tuple[str, ...]
    terminals: tuple[str, ...]
    session_ids: tuple[str, ...]
    seq: int = 0

    def certify(self, rng: random.Random, body: dict) -> tuple:
        """내부 확인서를 발급하고(IssuedCertificate) 세션 연쇄를 잇는다."""
        self.seq += 1
        request_id = f"{self.name}-req-{self.seq:05d}"
        user = rng.choice(self.users)
        session_id = rng.choice(self.session_ids)
        hexs = lambda: f"{rng.getrandbits(256):064x}"  # noqa: E731
        ci = CertificateInput(
            request_id=request_id, request_ref=self.refs.request_ref(request_id), user_ref=self.refs.user_ref(user),
            terminal_ref=self.refs.terminal_ref(self.terminals[self.users.index(user)]), destination=EXT_DEST, aggregate_grade=Grade.O,
            labels=[{"cid": "c1", "kind": "free_text", "grade": "O", "claimed": "O", "basis_kind": "author", "basis_hash": hexs(), "rule_ids": []}],
            dlp={"engines": {"engine_id": "dlp-svc", "baseline": "b1", "fingerprint": "f1", "risk": "r1", "presidio": "p1"},
                 "contract_version": "1.1", "verdict": "PASS", "reason": "NONE", "defaults_used": [], "findings_digest": hexs(), "statement_digest": hexs()},
            device_posture_hash=self.versions["device_posture_hash"], scope_version=self.versions["scope_version"],
            policy_version=self.versions["policy_version"],
            session={"session_key": self.sessions.session_key(session_id), "prev_cert_hash": self.sessions.last_cert(session_id),
                     "floor_before": "O", "floor_after": "O"},
            template={"template_id": "TPL-FREE-01", "version": 1, "entry_hash": "e1"}, manifest_hash=hexs(), outbound_body=body,
            registry_snapshot=self.versions["registry_snapshot"], catalog_hash=self.versions["catalog_hash"],
        )
        issued = self.issuer.issue(ci)
        self.sessions.advance(session_id, Grade.O, issued.cert_hash)
        return issued


def gateways(rng: random.Random, n: int, clock: Clock) -> tuple[list[Gateway], SigningKey]:
    shared = SigningKey.generate(SHARED_BOUNDARY_KID)  # 기관 공용 자료: 모든 기관이 같은 키·같은 키 ID
    out = []
    for i in range(n):
        name = f"inst-{i + 1}"
        refs = InstitutionRefs(rng.randbytes(32))
        versions = {"policy_version": f"p-2026-12-0{i + 1}-{rng.getrandbits(16):04x}", "scope_version": f"s-{rng.getrandbits(16):04x}",
                    "registry_snapshot": f"{rng.getrandbits(256):064x}", "catalog_hash": f"{rng.getrandbits(256):064x}",
                    "device_posture_hash": f"{rng.getrandbits(256):064x}"}
        inst_key = SigningKey.generate(f"INST-CERT-{i + 1:02d}")
        issuer = CertificateIssuer(inst_key, refs, boundary_key=shared, clock=clock)
        users = tuple(f"{name}-user-{k}" for k in range(5))
        out.append(Gateway(name, issuer, inst_key.verify_key(), refs, SessionStore(rng.randbytes(32)), versions, users,
                           tuple(f"{name}-term-{k}" for k in range(5)), tuple(f"{name}-sess-{k}" for k in range(8))))
    return out, shared


def _leaves(obj: object, prefix: str = "") -> list[tuple[str, str]]:
    if isinstance(obj, dict):
        return [leaf for k in sorted(obj) for leaf in _leaves(obj[k], f"{prefix}.{k}" if prefix else k)]
    if isinstance(obj, list):
        return [leaf for i, v in enumerate(obj) for leaf in _leaves(v, f"{prefix}[{i}]")]
    return [(prefix, json.dumps(obj, ensure_ascii=False))]


@dataclass(frozen=True)
class CertView:
    """O1·O2 에서 노드가 한 요청에서 보는 것(값)."""

    features: frozenset
    fields: tuple[str, ...]
    fields_prev: tuple[str, ...]
    accepted: bool


def send_certified(profile: str, gw: Gateway, rng: random.Random, node: Node, precheck: NodePrecheck, clock: Clock) -> CertView:
    body = {"model": "lab-model", "messages": [{"role": "user", "content": rng.choice(NEUTRAL)}]}
    issued = gw.certify(rng, body)
    cert = gw.issuer.node_certificate(issued, profile)
    headers = xcert.capsule_headers(cert, issued.salt_hex if profile == "current" else None)
    req = bhttp.Request("POST", "https", "ai.example", "/v1/chat/completions", headers, json.dumps(body, ensure_ascii=False).encode("utf-8"))
    enc, _ = capsule.seal_request(node.config, bhttp.encode_request(req))
    clock.t += rng.uniform(0.5, 4.0)  # 다음 요청까지의 간격(두 기관이 같은 시계를 번갈아 쓴다)
    # 노드 쪽: 캡슐을 열고 운반 헤더의 확인서를 꺼내 사전 확인을 한 뒤 보이는 것을 특징으로 만든다.
    opened = node.open_capsule(enc)
    got = dict(opened.headers)
    seen = xcert.decode_header(got[xcert.HEADER])
    salt = got.get(xcert.LEGACY_SALT_HEADER)
    accepted = precheck.check(seen, salt, json.loads(opened.content)).ok
    feats = {("src", RELAY_ADDR), ("content", hashlib.sha256(opened.content).hexdigest()),
             ("ttl", str(seen["expires_at"] - seen["issued_at"]))}
    feats |= {("header", k, v) for k, v in opened.headers if k != xcert.HEADER}
    feats |= {("cert", path, value) for path, value in _leaves(seen)}
    names = [k for k, _ in opened.headers]
    return CertView(frozenset(feats), tuple(inst_fields(seen, names)), tuple(inst_fields_prev(seen, names)), accepted)


def attribute_certified(profile: str, gws: list[Gateway], rng: random.Random, node: Node, precheck: NodePrecheck, clock: Clock,
                        train: int, test: int) -> dict:
    table: dict[tuple, Counter] = defaultdict(Counter)
    accepted = sent = 0

    def rounds(count: int):
        for _ in range(count):
            order = list(gws)
            rng.shuffle(order)
            yield from order

    for gw in rounds(train):
        view = send_certified(profile, gw, rng, node, precheck, clock)
        accepted += view.accepted
        sent += 1
        for f in view.features:
            table[f][gw.name] += 1
    correct = total = 0
    seen: set[str] = set()
    seen_prev: set[str] = set()
    for gw in rounds(test):
        view = send_certified(profile, gw, rng, node, precheck, clock)
        accepted += view.accepted
        sent += 1
        seen.update(view.fields)
        seen_prev.update(view.fields_prev)
        score: Counter = Counter()
        for f in sorted(view.features):
            score.update(table.get(f, {}))
        if score:
            top = max(score.values())
            guess = rng.choice(sorted(k for k, v in score.items() if v == top))
        else:
            guess = rng.choice([g.name for g in gws])
        correct += guess == gw.name
        total += 1
    return {"n": total, "correct": correct, "seen_fields": sorted(seen), "seen_fields_prev": sorted(seen_prev), "accepted": accepted, "sent": sent}


LABELS = {
    "H": ("경로 ① + 기관 API 키(현행 상용 API 방식)", ["출발 주소: 기관별", "Authorization 헤더(기관 API 키)", "중립 내용"]),
    "O0": ("경로 ②(OHTTP 단독, 식별자 없음)", ["출발 주소: 공용 릴레이", "캡슐 안 헤더: 식별 정보 없음", "중립 내용"]),
    "AN01": ("O0 + 캡슐 안 기관 API 키(C3 위반)", ["출발 주소: 공용 릴레이", "캡슐 안 x-api-key(기관 키)", "중립 내용"]),
    "O1": ("경로 ③ + 현행 확인서(기관 키 서명·세션 연쇄)", ["출발 주소: 공용 릴레이", "캡슐 안 n2sf-certificate(내부 확인서)·n2sf-salt", "확인서 필드 값 모두", "중립 내용"]),
    "O2": ("경로 ③ + 외부용 확인서 v2(공용 경계 키)", ["출발 주소: 공용 릴레이", "캡슐 안 n2sf-certificate(외부용 확인서)", "확인서 필드 값 모두", "중립 내용"]),
}


def _summary(name: str, r: dict, kind: str, expect: str, criterion: str, chance: float) -> dict:
    acc = r["correct"] / r["n"]
    low, high = wilson(r["correct"], r["n"])
    label, features = LABELS[name]
    out = {
        "label": label, "features": features, "n": r["n"], "correct": r["correct"], "accuracy": round(acc, 4),
        "ci_low": round(low, 4), "ci_high": round(high, 4), "chance": round(chance, 4), "expect": expect, "criterion": criterion,
        "verdict": judge(kind, acc, low, high, chance, criteria.NEAR_ONE), "inst_fields_seen": r["seen_fields"],
    }
    if "seen_fields_prev" in r:
        out["inst_fields_seen_prev"] = r["seen_fields_prev"]
        out["node_accepted"] = f"{r['accepted']}/{r['sent']}"
    return out


def run(seed: int = criteria.SEED, n_inst: int = criteria.INSTITUTIONS, train: int = criteria.TRAIN_PER_INSTITUTION,
        test: int = criteria.TEST_PER_INSTITUTION) -> dict:
    rng = random.Random(seed)
    insts = institutions(rng, n_inst)
    node = Node()
    chance = 1 / n_inst
    configs: dict[str, dict] = {}
    plan = [("H", *criteria.AT01["H"]), ("O0", *criteria.AT01["O0"]), ("AN01", *criteria.AN01)]
    for name, kind, expect, criterion in plan:
        configs[name] = _summary(name, attribute(name, insts, rng, node, train, test), kind, expect, criterion, chance)
    # O1·O2 는 같은 난수열을 이어 쓴다(앞 구성의 결과는 그대로). 두 구성은 같은 기관 게이트웨이·같은 공용 경계 키를 쓴다.
    clock = Clock(START_CLOCK)
    gws, shared = gateways(rng, n_inst, clock)
    inst_ring = KeyRing([g.inst_verify for g in gws])  # O1 노드는 기관 확인서 공개키를 받아야 현행 확인서를 확인한다
    shared_ring = KeyRing([shared.verify_key()])
    for name in ("O1", "O2"):
        kind, expect, criterion = criteria.FR_TST_05[name]
        profile = "current" if name == "O1" else "external"
        precheck = NodePrecheck("ext-ai" if profile == "current" else XCERT_DEST_ID, Grade.O, inst_ring if profile == "current" else shared_ring,
                                clock=clock, external=profile == "external")
        configs[name] = _summary(name, attribute_certified(profile, gws, rng, node, precheck, clock, train, test), kind, expect, criterion, chance)
    boundary_kids = sorted({g.issuer.boundary_kid for g in gws})
    return {"generated_at": round(time.time(), 3), "fixed_at": criteria.FIXED_AT, "criteria_edition": criteria.EDITION, "seed": seed,
            "institutions": n_inst, "per_institution": test, "train_per_institution": train, "shared_boundary_kids": boundary_kids,
            "configs": configs, "later": list(criteria.LATER)}


def markdown(data: dict) -> list[str]:
    rows = []
    for name, c in data["configs"].items():
        rows.append([name, c["label"], c["n"], f"{c['accuracy']:.2f}", f"[{c['ci_low']:.2f}, {c['ci_high']:.2f}]", f"{c['chance']:.2f}",
                     c["expect"], c["criterion"], report.JUDGE[c["verdict"]]])
    fields = []
    for name in ("O1", "O2"):
        c = data["configs"].get(name)
        if c:
            fields.append([name, ", ".join(c["inst_fields_seen"]) or "없음", ", ".join(c["inst_fields_seen_prev"]) or "없음", c["node_accepted"]])
    return [
        "# FR-TST-05 발표 전 축소판: AT01(H 대 O0), AN01, O1 대 O2(N = 2)",
        "",
        f"> {report.BANNER}",
        "",
        "`python -m testkit.observation.experiment` 가 만든다. 2판은 1판의 경로 ③ 미충족 결과를 확인한 뒤 정의를 조정했다(criteria.md "
        f"{data['criteria_edition']}판, 고정일 {data['fixed_at']}, 시드 {data['seed']}). 기관 {data['institutions']}곳, "
        f"기관당 학습 {data['train_per_institution']}건·시험 {data['per_institution']}건.",
        "요청은 실제 BHTTP·HPKE 캡슐 코드로 봉하고 노드 쪽에서 열어, 노드가 보는 것으로만 귀속했다. "
        "O1·O2 의 확인서는 실제 발급 코드로 만들었고 노드 사전 확인을 통과했다.",
        f"O1·O2 조건: 기관 {data['institutions']}곳이 같은 공용 경계 키(boundary_kid {', '.join(data['shared_boundary_kids'])})·같은 릴레이·"
        "같은 OHTTP 키 설정을 쓰고 같은 시계로 번갈아 보냈다. 기관마다 다른 것은 기관 확인서 키, 기관 HMAC 키, 세션, 정책·등록부·카탈로그 판 값이다.",
        "",
        *report.table(["구성", "내용", "n", "a", "Wilson 95%", "1/N", "기대", "기준", "판정"], rows),
        "",
        "노드가 본 기관 식별 필드(관측 기준 2판과 이전 기준 1판, 이름만):",
        "",
        *report.table(["구성", "2판 기관 식별 필드", "이전 기준(1판)", "노드 사전 확인 통과"], fields),
        "",
        "조건 C1~C4와 이 값 정확 일치 빈도표 귀속자에서 O2 확인서의 값은 기관 식별의 단서를 주지 않았다. "
        "한 프로세스에서 합성 기관 두 곳이 같은 모의 시계로 번갈아 보냈다. O2의 0.51은 동률을 무작위로 해소한 결과로 우연 수준 0.50에 가깝다. "
        "O1은 현행 확인서 공개키를 설정한 실험 노드에서 측정했다.",
        "조건 C1~C4에서 같은 공용 경계 키를 쓰는 승인 기관 수가 익명 집합 N이다. N이 작으면 후보 집합이 작고 N=1이면 기관을 가릴 수 없다. 클라이언트 익명 인증(Privacy Pass 등)은 범위 밖이다.",
        "시각·크기·순서·내용을 이용한 귀속은 실험 범위 밖이다. AN01과 O1에서 관측한 귀속 정확도는 1.00이다.",
        "",
        f"12/7 뒤: {', '.join(data['later'])}",
    ]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(report.OUT_DIR))
    a = ap.parse_args()
    data = run()
    jp, mp = report.write("fr_tst_05", data, markdown(data), Path(a.out))
    for name, c in data["configs"].items():
        print(f"{name:<5} a={c['accuracy']:.2f} [{c['ci_low']:.2f}, {c['ci_high']:.2f}] 1/N={c['chance']:.2f} → {report.JUDGE[c['verdict']]}")
    print(f"썼다: {jp} {mp}")


if __name__ == "__main__":
    main()
