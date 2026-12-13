"""SDPN 학습 모델 추론기(ml-logreg-l2-v1.0) + 계산 근거 투명화(Explainable Trace).

train_model.py 가 학습해 저장한 model_weights.json 을 읽어 순수 Python 표준 라이브러리만으로
실시간 추론한다(외부 ML 패키지 불필요, 지연 < 0.1ms).
모든 피처의 원시값, z-score 표준화 값, 학습된 가중치, 로짓 기여도(w_i * z_i), 절편(b),
로짓 합(z), 시그모이드 위험 확률(p_risk), 최종 신뢰도(TS = 1 - p_risk)를 투명하게 반환한다.
"""
from __future__ import annotations

import json
import math
from functools import lru_cache
from pathlib import Path

WEIGHTS_PATH = Path(__file__).resolve().parent / "model_weights.json"
FLOW_SET = frozenset({"duration", "src_bytes", "dst_bytes", "count", "srv_count", "serror_rate", "rerror_rate", "same_srv_rate"})


def sigmoid(z: float) -> float:
    if z >= 0:
        e = math.exp(-min(z, 60.0))
        return 1.0 / (1.0 + e)
    e = math.exp(max(z, -60.0))
    return e / (1.0 + e)


@lru_cache(maxsize=1)
def load_artifact() -> dict:
    return json.loads(WEIGHTS_PATH.read_text(encoding="utf-8"))


def _eval_linear(model: dict, feat: dict[str, float], labels: dict[str, str]) -> dict:
    bias = float(model["bias"])
    z = bias
    terms = []
    for name, mean, std, weight in zip(model["features"], model["means"], model["stds"], model["weights"]):
        raw = float(feat.get(name, 0.0))
        z_val = (raw - mean) / std
        contrib = weight * z_val
        z += contrib
        terms.append({
            "feature": name,
            "label": labels.get(name, name),
            "group": "flow" if name in FLOW_SET else "gateway",
            "raw": round(raw, 4),
            "mean": round(mean, 4),
            "std": round(std, 4),
            "z_score": round(z_val, 4),
            "weight": round(weight, 4),
            "contribution": round(contrib, 4),
        })
    temp = max(0.1, float(model.get("temperature", 1.0)))
    shift = float(model.get("logit_shift", 0.0))
    scaled_z = (z - shift) / temp
    p_risk = sigmoid(scaled_z)
    trust = max(0.0, min(1.0, 1.0 - p_risk))
    return {
        "bias": round(bias, 4),
        "logit": round(z, 4),
        "logit_shift": round(shift, 4),
        "temperature": round(temp, 4),
        "scaled_logit": round(scaled_z, 4),
        "risk_prob": round(p_risk, 4),
        "trust": round(trust, 4),
        "formula": "TS = 1 - σ(((b + Σ wᵢ · (xᵢ - μᵢ) / σᵢ) - c) / T)",
        "terms": terms,
    }


def predict_trust(flow: dict[str, float], gateway_counters: dict[str, float]) -> dict:
    """학습된 흐름 모델(8종)과 결합 모델(14종)을 추론하고 전체 계산 추적(calculation_trace)을 돌려준다."""
    art = load_artifact()
    labels = art.get("feature_labels", {})
    feat = {
        "duration": float(flow.get("duration", 0.0)),
        "src_bytes": math.log1p(max(0.0, float(flow.get("src_bytes", 0.0)))),
        "dst_bytes": math.log1p(max(0.0, float(flow.get("dst_bytes", 0.0)))),
        "count": float(flow.get("count", 0.0)),
        "srv_count": float(flow.get("srv_count", 0.0)),
        "serror_rate": float(flow.get("serror_rate", 0.0)),
        "rerror_rate": float(flow.get("rerror_rate", 0.0)),
        "same_srv_rate": float(flow.get("same_srv_rate", 1.0)),
        "label_mismatches": float(gateway_counters.get("label_mismatches", 0.0)),
        "policy_risk_cnt": float(gateway_counters.get("policy_risk_cnt", 0.0)),
        "path_downgrade_cnt": float(gateway_counters.get("path_downgrade_cnt", 0.0)),
        "inbound_fail_cnt": float(gateway_counters.get("inbound_fail_cnt", 0.0)),
        "c_attempts": float(gateway_counters.get("c_attempts", 0.0)),
        "egress_mb": float(gateway_counters.get("egress_mb", 0.0)),
    }
    flow_out = _eval_linear(art["flow_model"], feat, labels)
    comb_out = _eval_linear(art["combined_model"], feat, labels)

    # 기준 정상 상태(모든 위반 0, 오류율 0, same_srv_rate=1) 대비 각 그룹별 신뢰도 기여(delta) 산출
    baseline_feat = {
        "duration": 10.0,
        "src_bytes": math.log1p(300.0),
        "dst_bytes": math.log1p(200.0),
        "count": 1.0,
        "srv_count": 1.0,
        "serror_rate": 0.0,
        "rerror_rate": 0.0,
        "same_srv_rate": 1.0,
        "label_mismatches": 0.0,
        "policy_risk_cnt": 0.0,
        "path_downgrade_cnt": 0.0,
        "inbound_fail_cnt": 0.0,
        "c_attempts": 0.0,
        "egress_mb": 0.0,
    }
    base_terms = {t["feature"]: t["contribution"] for t in _eval_linear(art["combined_model"], baseline_feat, labels)["terms"]}
    # 로짓 증가분(위험 방향)을 확률 감소(신뢰도 감점)로 비례 배분하여 직관적 막대 차트·호환성 유지
    pos_excess: list[tuple[str, str, float, dict]] = []
    flow_excess = 0.0
    for t in comb_out["terms"]:
        excess = max(0.0, t["contribution"] - base_terms.get(t["feature"], 0.0))
        if t["group"] == "flow":
            flow_excess += excess
        else:
            pos_excess.append((t["feature"], t["label"], excess, t))

    total_drop = max(0.0, 1.0 - comb_out["trust"])
    total_excess = flow_excess + sum(x[2] for x in pos_excess)
    scale = (total_drop / total_excess) if total_excess > 1e-6 else 0.0

    contributors = [
        {
            "feature": "flow_risk",
            "label": "NetFlow 흐름 이상(8종 ML)",
            "delta": -round(flow_excess * scale, 4),
            "logit_delta": round(flow_excess, 4),
        }
    ]
    for fname, flabel, ex, term in pos_excess:
        contributors.append({
            "feature": fname,
            "label": flabel,
            "delta": -round(ex * scale, 4),
            "logit_delta": round(ex, 4),
            "raw": term["raw"],
            "weight": term["weight"],
            "z_score": term["z_score"],
        })

    return {
        "model_kind": art["model_kind"],
        "algorithm": art["algorithm"],
        "trained": True,
        "ts_flow": flow_out["trust"],
        "ts_combined": comb_out["trust"],
        "contributors": contributors,
        "calculation": {
            "flow_model": flow_out,
            "combined_model": comb_out,
        },
        "model_meta": {
            "model_kind": art["model_kind"],
            "algorithm": art["algorithm"],
            "dataset": art["dataset"],
            "evaluation": art["evaluation"],
        },
    }
