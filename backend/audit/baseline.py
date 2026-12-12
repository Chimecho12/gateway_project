"""기준선·집계 통계(FR-DPB-04~06, FR-DPC-03·04, RD-DP-04). 외부 통계 패키지 없이 이항 분포를 직접 셈한다.

  ci95(k, n)        일치 k/n 의 Clopper–Pearson 양측 95% 구간(예: 20/20 → 0.832~1.0)
  upper_bound(x, n) 불일치 x/n 의 단측 95% 상한 u(예: 0/20 → 0.139)
  m_star(u, n)      불일치 확률 u 일 때 n건 창에서 P(X ≥ m) ≤ 0.05 인 가장 작은 m(집계 경보 임계)
  aggregate(...)    최근 n건(검증 성공해 대조한 표본)의 불일치 수와 m* 로 G-OK·G-ALM
경계값은 이분 탐색(80회)으로 구한다. 결과는 소수 넷째 자리로 반올림해 기록한다.
"""
from __future__ import annotations

from math import comb

from backend.common.codes_audit import MISMATCH_CODES

ALPHA = 0.05


def cdf(k: int, n: int, p: float) -> float:
    """P(X ≤ k), X ~ Bin(n, p)."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    return min(1.0, sum(comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k + 1)))


def sf(m: int, n: int, p: float) -> float:
    """P(X ≥ m)."""
    return 1.0 - cdf(m - 1, n, p)


def _solve(f, target: float) -> float:
    """[0,1] 에서 단조 감소 함수 f(p) = target 인 p."""
    lo, hi = 0.0, 1.0
    for _ in range(80):
        mid = (lo + hi) / 2
        if f(mid) > target:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def upper_bound(x: int, n: int, alpha: float = ALPHA) -> float:
    """불일치 x/n 의 단측 (1-alpha) 상한: P(X ≤ x; n, u) = alpha."""
    if n <= 0:
        raise ValueError("n")
    if x >= n:
        return 1.0
    return _solve(lambda p: cdf(x, n, p), alpha)


def ci95(k: int, n: int) -> tuple[float, float]:
    """일치 k/n 의 Clopper–Pearson 양측 95% 구간."""
    if n <= 0 or not 0 <= k <= n:
        raise ValueError("k/n")
    lo = 0.0 if k == 0 else 1.0 - _solve(lambda q: cdf(n - k, n, q), 0.025)
    hi = 1.0 if k == n else _solve(lambda p: cdf(k, n, p), 0.025)
    return lo, hi


def m_star(u: float, n: int, alpha: float = ALPHA) -> int:
    """P(X ≥ m; n, u) ≤ alpha 인 가장 작은 m. 없으면 n + 1(경보 불가)."""
    for m in range(0, n + 2):
        if sf(m, n, u) <= alpha:
            return m
    return n + 1


def baseline_record(*, baseline_id: str, dp_reg_id: str, dataset_version: str, measured_at: str, method: str, n: int, k: int,
                    window_n: int, sample_refs: list[str]) -> dict:
    """기준선 기록(FR-DPB-04·05). k = 일치 수. sample_refs 는 표본 참조 해시만."""
    lo, hi = ci95(k, n)
    u = upper_bound(n - k, n)
    return {"baseline_id": baseline_id, "dp_reg_id": dp_reg_id, "dataset_version": dataset_version, "measured_at": measured_at,
            "method": method, "n": n, "k": k, "ci95": [round(lo, 4), round(hi, 4)], "u": round(u, 4), "window_n": window_n,
            "m_star": m_star(u, window_n), "sample_refs": list(sample_refs)}


def accumulate(base: dict, extra_n: int, extra_k: int, *, baseline_id: str, measured_at: str) -> dict:
    """정직 표본(A-OK·A-QNT 확인분) 추가 측정을 더해 u·m* 를 다시 셈한다(FR-DPB-06)."""
    return baseline_record(baseline_id=baseline_id, dp_reg_id=base["dp_reg_id"], dataset_version=base["dataset_version"],
                           measured_at=measured_at, method=f"{base['method']}+acc", n=base["n"] + extra_n, k=base["k"] + extra_k,
                           window_n=base["window_n"], sample_refs=list(base.get("sample_refs", [])))


def aggregate(codes: list[str], baseline: dict | None, window_n: int) -> dict:
    """최근 window_n 건(대조한 표본: A-OK 와 불일치 코드)의 집계. 기준선이 없으면 m*·판정은 비운다(경보를 만들지 않는다)."""
    compared = [c for c in codes if c == "A-OK" or c in MISMATCH_CODES][-window_n:]
    mismatches = sum(1 for c in compared if c in MISMATCH_CODES)
    ms = baseline.get("m_star") if isinstance(baseline, dict) else None
    verdict = None if ms is None else ("G-ALM" if mismatches >= ms else "G-OK")
    return {"n": len(compared), "mismatches": mismatches, "m_star": ms, "verdict": verdict}
