"""FR-LAB-12 노드 측 적 모델(실험용 분석기). 노드 운영자가 볼 수 있는 것만 입력으로 받는다.

  MetadataAnalyzer  노드 기록의 시각(도착 간격)·크기·순서 특징(구간화)의 기관별 빈도 → 확률
  FieldAnalyzer     캡슐 안 헤더·확인서 필드 값의 기관별 빈도(experiment.py 의 빈도표 귀속자와 같은 방식) → 확률
  ContentAnalyzer   기관별 공개 자료로 학습한 TF-IDF + 다항 로지스틱 회귀(순수 파이썬, 고정 시드) → 확률
  combine           위 확률의 곱(로그 합)으로 결합. 공모 모사(AN05)에서만 릴레이 기록(RelayJoin)을 더한다
  auc               두 집합 점수의 AUC(Mann-Whitney, 동점 0.5) — 연결 실험(LK01·AN02·AN03)
scikit-learn 을 쓰지 않는다(서비스·시험 의존을 늘리지 않는다). 입력 글은 메모리에서만 쓰고 결과에는 남기지 않는다.
"""
from __future__ import annotations

import math
import random
import re
from collections import Counter, defaultdict

TOKEN = re.compile(r"[0-9A-Za-z가-힣]+")


def tokens(text: str) -> list[str]:
    """어절 + 어절 안 글자 2-gram(한국어 조사·어미 변화를 흡수)."""
    out: list[str] = []
    for w in TOKEN.findall(text.lower()):
        out.append("w:" + w)
        out.extend("c:" + w[i:i + 2] for i in range(len(w) - 1))
    return out


class Tfidf:
    def fit(self, docs: list[str]) -> "Tfidf":
        df: Counter = Counter()
        for d in docs:
            df.update(set(tokens(d)))
        n = len(docs)
        self.idf = {t: math.log((1 + n) / (1 + c)) + 1.0 for t, c in df.items()}
        return self

    def transform(self, doc: str) -> dict[str, float]:
        tf = Counter(t for t in tokens(doc) if t in self.idf)
        vec = {t: (1 + math.log(c)) * self.idf[t] for t, c in tf.items()}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return {t: v / norm for t, v in vec.items()}


def cosine(a: dict[str, float], b: dict[str, float]) -> float:
    if len(a) > len(b):
        a, b = b, a
    return sum(v * b.get(t, 0.0) for t, v in a.items())


def _softmax(scores: dict[str, float]) -> dict[str, float]:
    m = max(scores.values())
    ex = {k: math.exp(v - m) for k, v in scores.items()}
    s = sum(ex.values())
    return {k: v / s for k, v in ex.items()}


class ContentAnalyzer:
    """TF-IDF + 다항 로지스틱 회귀(L2, 확률적 경사 하강, 고정 시드)."""

    def __init__(self, seed: int, epochs: int = 30, lr: float = 0.5, l2: float = 1e-4) -> None:
        self.rng, self.epochs, self.lr, self.l2 = random.Random(seed), epochs, lr, l2

    def fit(self, texts: list[str], labels: list[str]) -> "ContentAnalyzer":
        self.vec = Tfidf().fit(texts)
        self.classes = sorted(set(labels))
        self.w: dict[str, dict[str, float]] = {c: defaultdict(float) for c in self.classes}
        self.b = {c: 0.0 for c in self.classes}
        data = [(self.vec.transform(t), y) for t, y in zip(texts, labels)]
        for _ in range(self.epochs):
            self.rng.shuffle(data)
            for x, y in data:
                p = self._proba(x)
                for c in self.classes:
                    g = p[c] - (1.0 if c == y else 0.0)
                    wc = self.w[c]
                    for t, v in x.items():
                        wc[t] -= self.lr * (g * v + self.l2 * wc[t])
                    self.b[c] -= self.lr * g
        return self

    def _proba(self, x: dict[str, float]) -> dict[str, float]:
        return _softmax({c: self.b[c] + sum(v * self.w[c].get(t, 0.0) for t, v in x.items()) for c in self.classes})

    def predict_proba(self, text: str) -> dict[str, float]:
        return self._proba(self.vec.transform(text))


class CountAnalyzer:
    """이산 특징 묶음 → 기관별 빈도(라플라스 평활) 확률. 메타데이터·확인서 필드 분석기의 바탕."""

    def __init__(self, alpha: float = 1.0) -> None:
        self.alpha = alpha
        self.table: dict[object, Counter] = defaultdict(Counter)
        self.totals: Counter = Counter()

    def fit(self, feats: list[frozenset], labels: list[str]) -> "CountAnalyzer":
        self.classes = sorted(set(labels))
        for fs, y in zip(feats, labels):
            self.totals[y] += 1
            for f in fs:
                self.table[f][y] += 1
        return self

    def predict_proba(self, fs: frozenset) -> dict[str, float]:
        logp = {c: 0.0 for c in self.classes}
        for f in fs:
            row = self.table.get(f)
            if not row:
                continue  # 학습에서 못 본 값은 단서가 아니다
            for c in self.classes:
                logp[c] += math.log((row[c] + self.alpha) / (self.totals[c] + 2 * self.alpha))
        return _softmax(logp)


def metadata_features(size: int, gap: float, position: int) -> frozenset:
    """크기(64바이트 구간)·도착 간격(0.5초 구간)·순서(10건 안 자리)."""
    return frozenset({("size", size // 64), ("gap", min(int(gap / 0.5), 20)), ("pos", position % 10)})


class MetadataAnalyzer(CountAnalyzer):
    pass


class FieldAnalyzer(CountAnalyzer):
    pass


def combine(*probas: dict[str, float]) -> dict[str, float]:
    classes = sorted(set().union(*probas))
    return _softmax({c: sum(math.log(max(p.get(c, 1e-12), 1e-12)) for p in probas) for c in classes})


def decide(proba: dict[str, float], rng: random.Random) -> str:
    """가장 큰 확률(1e-9 안의 동률은 고정 시드 난수로)."""
    top = max(proba.values())
    return rng.choice(sorted(c for c, v in proba.items() if top - v <= 1e-9))


class RelayJoin:
    """공모 모사(AN05): 릴레이 기록(도착 시각, 출발 주소)을 노드 도착 시각과 가장 가까운 것으로 잇는다."""

    def __init__(self, relay_log: list[tuple[float, str]], addr_to_inst: dict[str, str]) -> None:
        self.log = sorted(relay_log)
        self.map = addr_to_inst

    def predict_proba(self, node_time: float, classes: list[str]) -> dict[str, float]:
        if not self.log:
            return {c: 1 / len(classes) for c in classes}
        _, addr = min(self.log, key=lambda e: abs(e[0] - node_time))
        hit = self.map.get(addr)
        return {c: (0.99 if c == hit else 0.01 / max(1, len(classes) - 1)) for c in classes}


def auc(pos: list[float], neg: list[float]) -> float:
    """P(같은 쪽 점수 > 다른 쪽 점수) + 0.5 × P(동점)."""
    if not pos or not neg:
        raise ValueError("두 집합이 모두 있어야 한다")
    allv = sorted([(s, 1) for s in pos] + [(s, 0) for s in neg])
    ranks: list[float] = [0.0] * len(allv)
    i = 0
    while i < len(allv):
        j = i
        while j + 1 < len(allv) and allv[j + 1][0] == allv[i][0]:
            j += 1
        r = (i + j) / 2 + 1
        for k in range(i, j + 1):
            ranks[k] = r
        i = j + 1
    rank_pos = sum(r for r, (_, y) in zip(ranks, allv) if y == 1)
    n1, n0 = len(pos), len(neg)
    return (rank_pos - n1 * (n1 + 1) / 2) / (n1 * n0)
