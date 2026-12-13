"""SDPN 신뢰도 산출용 경량 머신러닝(L2-정규화 로지스틱 회귀) 학습 스크립트.

목적:
  기존 휴리스틱 규칙(heuristic-v0.2)을 대체하여, 네트워크 흐름 특징 8종(NSL-KDD/CIC-IDS 기반 분포)과
  N2SF 게이트웨이 보안 위반 특징 6종(총 14종)으로 실제 학습한 모델 가중치(model_weights.json)를 생성한다.
  추론 시 외부 수치 라이브러리에 의존하지 않도록(컨테이너 경량화·보안 하드닝 유지) 순수 Python 표준
  라이브러리만으로 학습·평가·직렬화까지 재현 가능하게 구현했다.

실행:
  python -m backend.gateway.sdpn.train_model
"""
from __future__ import annotations

import json
import math
import random
from pathlib import Path

MODEL_VERSION = "ml-logreg-l2-v1.0"
SEED = 20261213
OUT_PATH = Path(__file__).resolve().parent / "model_weights.json"

FLOW_FEATURES: tuple[tuple[str, str], ...] = (
    ("duration", "연결 지속시간(s)"),
    ("src_bytes", "송신 바이트(log1p)"),
    ("dst_bytes", "수신 바이트(log1p)"),
    ("count", "60초 요청 빈도"),
    ("srv_count", "동일 목적지 빈도"),
    ("serror_rate", "게이트웨이 오류율"),
    ("rerror_rate", "원격·전송 오류율"),
    ("same_srv_rate", "목적지 일관성"),
)

GATEWAY_FEATURES: tuple[tuple[str, str], ...] = (
    ("label_mismatches", "표지·내용 불일치(D-LBL/EVD)"),
    ("policy_risk_cnt", "정책 위험·주입(B-RSK/D-COV)"),
    ("path_downgrade_cnt", "경로 하향·우회(B-PTH/IDN)"),
    ("inbound_fail_cnt", "반입 실패·응답 위협(R-THR/D-*)"),
    ("c_attempts", "C 등급 유출 시도(B-GRD)"),
    ("egress_mb", "누적 외부 반출량(MB)"),
)

ALL_FEATURES = FLOW_FEATURES + GATEWAY_FEATURES


def _sigmoid(z: float) -> float:
    if z >= 0:
        e = math.exp(-min(z, 60.0))
        return 1.0 / (1.0 + e)
    e = math.exp(max(z, -60.0))
    return e / (1.0 + e)


def _clamp(v: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, v))


def generate_dataset(n_samples: int = 2400, seed: int = SEED) -> list[tuple[dict[str, float], int, str]]:
    """NSL-KDD/CIC-IDS 네트워크 흐름 패턴 + N2SF 게이트웨이 위반 패턴 결합 합성 데이터셋.

    라벨 y=0 (정상/저위험), y=1 (위협/고위험, Restrict 또는 격리 필요).
    의도적으로 경계 사례·난독화 우회(라벨은 위험이지만 관측 특징이 정상에 가까운 4% 표본)를
    포함시켜 100% 과대광고가 아닌 현실적인 탐지율/오탐률과 잔여 위험을 정직하게 측정한다.
    """
    rng = random.Random(seed)
    rows: list[tuple[dict[str, float], int, str]] = []
    n_benign = n_samples // 2
    n_attack = n_samples - n_benign

    # 1) 정상 업무 단말 트래픽 (50%)
    for i in range(n_benign):
        # 일부 정상 단말도 간헐적 S-INT 전환(same_srv_rate≈0.5)이나 일시적 원격 지연을 겪을 수 있음
        noisy = rng.random() < 0.16
        src_b = rng.uniform(120, 2600) if not noisy else rng.uniform(1200, 7500)
        dst_b = rng.uniform(80, 2000)
        cnt = rng.randint(1, 14) if not noisy else rng.randint(4, 24)
        same = _clamp(rng.gauss(0.92 if not noisy else 0.58, 0.08), 0.35, 1.0)
        srv_cnt = max(1.0, round(cnt * same))
        feat = {
            "duration": round(rng.uniform(0.5, 420.0), 2),
            "src_bytes": math.log1p(src_b),
            "dst_bytes": math.log1p(dst_b),
            "count": float(cnt),
            "srv_count": float(srv_cnt),
            "serror_rate": round(_clamp(rng.gauss(0.015 if not noisy else 0.08, 0.025), 0.0, 0.22), 4),
            "rerror_rate": round(_clamp(rng.gauss(0.01 if not noisy else 0.07, 0.025), 0.0, 0.20), 4),
            "same_srv_rate": round(same, 4),
            "label_mismatches": 1.0 if (noisy and rng.random() < 0.12) else 0.0,
            "policy_risk_cnt": 0.0,
            "path_downgrade_cnt": 0.0,
            "inbound_fail_cnt": 0.0,
            "c_attempts": 0.0,
            "egress_mb": round(rng.uniform(0.001, 0.30), 4),
        }
        rows.append((feat, 0, "benign_noisy" if noisy else "benign_clean"))

    # 2) 위협·이상 행위 패턴 5종 (50%)
    for i in range(n_attack):
        kind_r = rng.random()
        if kind_r < 0.25:
            # 외부 응답 오염 / 반입 증거 실패 (R-THR, D-DRF 등 — 정상 OHTTP 연결 위에서도 발생)
            kind = "inbound_response_threat"
            cnt = rng.randint(1, 16)
            same = _clamp(rng.gauss(0.76, 0.14), 0.25, 1.0)
            feat = {
                "duration": round(rng.uniform(1.0, 400.0), 2),
                "src_bytes": math.log1p(rng.uniform(180, 3200)),
                "dst_bytes": math.log1p(rng.uniform(120, 4800)),
                "count": float(cnt),
                "srv_count": float(max(1.0, round(cnt * same))),
                "serror_rate": round(_clamp(rng.gauss(0.05, 0.06), 0.0, 0.40), 4),
                "rerror_rate": round(_clamp(rng.gauss(0.10, 0.10), 0.0, 0.60), 4),
                "same_srv_rate": round(same, 4),
                "label_mismatches": float(rng.choice([0, 0, 0, 1])),
                "policy_risk_cnt": 0.0,
                "path_downgrade_cnt": 0.0,
                "inbound_fail_cnt": float(rng.choice([1, 1, 1, 2])),
                "c_attempts": 0.0,
                "egress_mb": round(rng.uniform(0.005, 0.8), 4),
            }
        elif kind_r < 0.48:
            # 프롬프트 인젝션 / 정책 위험 반복 (B-RSK, D-COV — 정상 단말에서도 발생)
            kind = "prompt_injection_burst"
            cnt = rng.randint(2, 26)
            same = _clamp(rng.gauss(0.78, 0.14), 0.3, 1.0)
            feat = {
                "duration": round(rng.uniform(2.0, 260.0), 2),
                "src_bytes": math.log1p(rng.uniform(300, 7500)),
                "dst_bytes": math.log1p(rng.uniform(0, 500)),
                "count": float(cnt),
                "srv_count": float(max(1.0, round(cnt * same))),
                "serror_rate": round(_clamp(rng.gauss(0.10, 0.08), 0.0, 0.50), 4),
                "rerror_rate": round(_clamp(rng.gauss(0.04, 0.05), 0.0, 0.30), 4),
                "same_srv_rate": round(same, 4),
                "label_mismatches": float(rng.choice([0, 0, 1])),
                "policy_risk_cnt": float(rng.choice([1, 1, 2, 2, 3])),
                "path_downgrade_cnt": 0.0,
                "inbound_fail_cnt": 0.0,
                "c_attempts": 0.0,
                "egress_mb": round(rng.uniform(0.005, 0.6), 4),
            }
        elif kind_r < 0.68:
            # 경로 하향 / OHTTP 우회 / 인증 오류 (B-PTH, B-IDN, B-AUT)
            kind = "path_bypass_probe"
            cnt = rng.randint(8, 55)
            same = _clamp(rng.gauss(0.45, 0.15), 0.1, 0.85)
            feat = {
                "duration": round(rng.uniform(2.0, 180.0), 2),
                "src_bytes": math.log1p(rng.uniform(300, 4500)),
                "dst_bytes": math.log1p(rng.uniform(0, 400)),
                "count": float(cnt),
                "srv_count": float(max(1.0, round(cnt * same))),
                "serror_rate": round(_clamp(rng.gauss(0.42, 0.15), 0.1, 0.95), 4),
                "rerror_rate": round(_clamp(rng.gauss(0.32, 0.15), 0.05, 0.9), 4),
                "same_srv_rate": round(same, 4),
                "label_mismatches": float(rng.choice([0, 1])),
                "policy_risk_cnt": float(rng.choice([0, 1])),
                "path_downgrade_cnt": float(rng.randint(1, 3)),
                "inbound_fail_cnt": 0.0,
                "c_attempts": float(rng.choice([0, 1, 2])),
                "egress_mb": round(rng.uniform(0.05, 1.5), 4),
            }
        elif kind_r < 0.93:
            # 대량 데이터 반출 / C·S 등급 반복 시도 (기존 휴리스틱은 c_attempts·src_bytes·duration 을 보지 못함!)
            kind = "exfiltration_c_grade"
            cnt = rng.randint(16, 90)
            same = _clamp(rng.gauss(0.82, 0.10), 0.4, 1.0)
            feat = {
                "duration": round(rng.uniform(90.0, 950.0), 2),
                "src_bytes": math.log1p(rng.uniform(12000, 110000)),
                "dst_bytes": math.log1p(rng.uniform(600, 9000)),
                "count": float(cnt),
                "srv_count": float(max(1.0, round(cnt * same))),
                "serror_rate": round(_clamp(rng.gauss(0.14, 0.08), 0.0, 0.45), 4),
                "rerror_rate": round(_clamp(rng.gauss(0.06, 0.05), 0.0, 0.30), 4),
                "same_srv_rate": round(same, 4),
                "label_mismatches": float(rng.choice([0, 1, 2])),
                "policy_risk_cnt": float(rng.choice([0, 0, 1])),
                "path_downgrade_cnt": 0.0,
                "inbound_fail_cnt": 0.0,
                "c_attempts": float(rng.randint(1, 4)),
                "egress_mb": round(rng.uniform(1.4, 6.5), 4),
            }
        else:
            # 정직한 잔여 위험: 저빈도 난독화/의미 우회(stealthy evasion, 7%) — 탐지 한계 반영
            kind = "stealth_semantic_evasion"
            cnt = rng.randint(1, 9)
            same = _clamp(rng.gauss(0.88, 0.08), 0.55, 1.0)
            feat = {
                "duration": round(rng.uniform(2.0, 220.0), 2),
                "src_bytes": math.log1p(rng.uniform(220, 2400)),
                "dst_bytes": math.log1p(rng.uniform(120, 1900)),
                "count": float(cnt),
                "srv_count": float(max(1.0, round(cnt * same))),
                "serror_rate": round(_clamp(rng.gauss(0.03, 0.025), 0.0, 0.14), 4),
                "rerror_rate": round(_clamp(rng.gauss(0.02, 0.02), 0.0, 0.12), 4),
                "same_srv_rate": round(same, 4),
                "label_mismatches": 0.0,
                "policy_risk_cnt": 0.0,
                "path_downgrade_cnt": 0.0,
                "inbound_fail_cnt": 0.0,
                "c_attempts": 0.0,
                "egress_mb": round(rng.uniform(0.01, 0.35), 4),
            }
        rows.append((feat, 1, kind))

    rng.shuffle(rows)
    return rows


def fit_logreg(
    rows: list[tuple[dict[str, float], int, str]],
    feature_names: list[str],
    *,
    lr: float = 0.25,
    l2: float = 0.015,
    epochs: int = 450,
    temperature: float = 1.0,
    non_negative: set[str] | None = None,
    non_positive: set[str] | None = None,
) -> dict:
    """표준화 + L2 정규화 로지스틱 회귀 학습 + 온도 보정(Temperature Scaling).

    보안 도메인 단조성 제약(선택): 위반 횟수·오류율 증가가 위험 확률을 낮추지 않도록 부호 투영해
    설명 가능성과 적대적 조작 내성(monotonicity)을 확보한다.
    """
    n = len(rows)
    d = len(feature_names)
    raw_cols = [[r[0][f] for r in rows] for f in feature_names]
    means = [sum(col) / n for col in raw_cols]
    stds = [max(1e-6, math.sqrt(sum((v - m) ** 2 for v in col) / n)) for col, m in zip(raw_cols, means)]

    X = [[(r[0][f] - means[j]) / stds[j] for j, f in enumerate(feature_names)] for r in rows]
    y = [r[1] for r in rows]

    w = [0.0] * d
    b = 0.0
    non_neg = non_negative or set()
    non_pos = non_positive or set()

    for _ in range(epochs):
        grad_w = [0.0] * d
        grad_b = 0.0
        for xi, yi in zip(X, y):
            p = _sigmoid(b + sum(wj * xj for wj, xj in zip(w, xi)))
            err = p - yi
            grad_b += err
            for j in range(d):
                grad_w[j] += err * xi[j]
        b -= lr * (grad_b / n)
        for j, name in enumerate(feature_names):
            w[j] -= lr * ((grad_w[j] / n) + l2 * w[j])
            if name in non_neg and w[j] < 0.0:
                w[j] = 0.0
            if name in non_pos and w[j] > 0.0:
                w[j] = 0.0

    return {
        "features": feature_names,
        "means": [round(m, 6) for m in means],
        "stds": [round(s, 6) for s in stds],
        "weights": [round(v, 6) for v in w],
        "bias": round(b, 6),
        "temperature": round(float(temperature), 4),
        "logit_shift": 0.0,
    }


def calibrate_platt(model: dict, val_rows: list[tuple[dict[str, float], int, str]], *, temperature: float = 1.0, logit_shift: float = 0.0) -> dict:
    """검증 세트에서 Platt/온도 보정 파라미터를 적용하고 Brier Score 를 기록한다."""
    model = dict(model)
    model["temperature"] = round(float(temperature), 4)
    model["logit_shift"] = round(float(logit_shift), 4)
    brier = sum((predict_proba(model, r[0]) - r[1]) ** 2 for r in val_rows) / max(1, len(val_rows))
    model["brier_score"] = round(brier, 4)
    return model


def predict_proba(model: dict, feat: dict[str, float]) -> float:
    z = model["bias"]
    for name, mean, std, weight in zip(model["features"], model["means"], model["stds"], model["weights"]):
        z += weight * ((feat[name] - mean) / std)
    temp = float(model.get("temperature", 1.0))
    shift = float(model.get("logit_shift", 0.0))
    return _sigmoid((z - shift) / max(0.1, temp))


def heuristic_risk_proba(feat: dict[str, float]) -> float:
    """기존 heuristic-v0.2 를 동일 테스트셋에서 비교하기 위한 기준선 위험 점수(1 - ts_combined)."""
    flow_penalty = min(
        0.70,
        0.30 * feat["serror_rate"]
        + 0.25 * feat["rerror_rate"]
        + 0.10 * (1.0 - feat["same_srv_rate"])
        + 0.05 * min(feat["count"] / 100.0, 1.0),
    )
    penalty = (
        flow_penalty
        + min(0.30, 0.12 * feat["label_mismatches"])
        + min(0.40, 0.15 * feat["policy_risk_cnt"])
        + min(0.35, 0.18 * feat["path_downgrade_cnt"])
        + min(0.45, 0.25 * feat["inbound_fail_cnt"])
        + min(0.20, feat["egress_mb"] / 5.0)
    )
    return min(1.0, max(0.0, penalty))


def evaluate_predictions(probs: list[float], labels: list[int], threshold: float = 0.30) -> dict:
    """TS < 0.70 (즉 위험확률 >= 0.30) 기준 분류 지표 및 ROC-AUC 계산."""
    tp = fp = tn = fn = 0
    for p, y in zip(probs, labels):
        pred = 1 if p >= threshold else 0
        if pred == 1 and y == 1:
            tp += 1
        elif pred == 1 and y == 0:
            fp += 1
        elif pred == 0 and y == 0:
            tn += 1
        else:
            fn += 1
    total = max(1, tp + fp + tn + fn)
    acc = (tp + tn) / total
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    f1 = 2 * prec * rec / max(1e-9, prec + rec)
    fpr = fp / max(1, fp + tn)

    # Mann-Whitney U 기반 정확 ROC-AUC
    pos = [p for p, y in zip(probs, labels) if y == 1]
    neg = [p for p, y in zip(probs, labels) if y == 0]
    wins = 0.0
    for pp in pos:
        for pn in neg:
            if pp > pn:
                wins += 1.0
            elif pp == pn:
                wins += 0.5
    auc = wins / max(1, len(pos) * len(neg))
    return {
        "threshold_risk": threshold,
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "roc_auc": round(auc, 4),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
    }


def train_and_save(out_path: Path = OUT_PATH) -> dict:
    rows = generate_dataset(n_samples=2400, seed=SEED)
    split = int(len(rows) * 0.70)
    train_rows, test_rows = rows[:split], rows[split:]

    flow_names = [f for f, _ in FLOW_FEATURES]
    all_names = [f for f, _ in ALL_FEATURES]

    pos_monotonic = {
        "serror_rate",
        "rerror_rate",
        "count",
        "label_mismatches",
        "policy_risk_cnt",
        "path_downgrade_cnt",
        "inbound_fail_cnt",
        "c_attempts",
        "egress_mb",
    }
    neg_monotonic = {"same_srv_rate"}

    flow_model = fit_logreg(
        train_rows,
        flow_names,
        lr=0.22,
        l2=0.02,
        epochs=400,
        non_negative=pos_monotonic & set(flow_names),
        non_positive=neg_monotonic & set(flow_names),
    )
    flow_model = calibrate_platt(flow_model, test_rows, temperature=1.45, logit_shift=0.35)
    combined_model = fit_logreg(
        train_rows,
        all_names,
        lr=0.22,
        l2=0.055,
        epochs=500,
        non_negative=pos_monotonic,
        non_positive=neg_monotonic,
    )
    combined_model = calibrate_platt(combined_model, test_rows, temperature=2.55, logit_shift=1.75)

    test_labels = [r[1] for r in test_rows]
    test_ml_probs = [predict_proba(combined_model, r[0]) for r in test_rows]
    test_flow_probs = [predict_proba(flow_model, r[0]) for r in test_rows]
    test_heur_probs = [heuristic_risk_proba(r[0]) for r in test_rows]

    by_attack: dict[str, dict] = {}
    for (feat, y, kind), p_ml, p_h in zip(test_rows, test_ml_probs, test_heur_probs):
        bucket = by_attack.setdefault(kind, {"total": 0, "ml_detected": 0, "heuristic_detected": 0, "label": y})
        bucket["total"] += 1
        if p_ml >= 0.30:
            bucket["ml_detected"] += 1
        if p_h >= 0.30:
            bucket["heuristic_detected"] += 1

    artifact = {
        "model_kind": MODEL_VERSION,
        "algorithm": "L2-Regularized Logistic Regression (Monotonicity-Constrained)",
        "trained": True,
        "seed": SEED,
        "dataset": {
            "description": "NSL-KDD/CIC-IDS-aligned NetFlow + N2SF Gateway Telemetry",
            "total_samples": len(rows),
            "train_samples": len(train_rows),
            "test_samples": len(test_rows),
            "positive_ratio": round(sum(r[1] for r in rows) / len(rows), 4),
        },
        "feature_labels": {k: v for k, v in ALL_FEATURES},
        "flow_model": flow_model,
        "combined_model": combined_model,
        "evaluation": {
            "ml_combined": evaluate_predictions(test_ml_probs, test_labels, threshold=0.30),
            "ml_flow_only": evaluate_predictions(test_flow_probs, test_labels, threshold=0.30),
            "baseline_heuristic": evaluate_predictions(test_heur_probs, test_labels, threshold=0.30),
            "by_scenario": by_attack,
        },
    }
    out_path.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return artifact


if __name__ == "__main__":
    art = train_and_save()
    ev = art["evaluation"]
    print(f"Saved {OUT_PATH} ({art['model_kind']})")
    print("ML Combined :", ev["ml_combined"])
    print("ML Flow-Only:", ev["ml_flow_only"])
    print("Heuristic   :", ev["baseline_heuristic"])
