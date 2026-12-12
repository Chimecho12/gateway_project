"""Wilson 점수 구간과 관측 판정(FR-TST-05). 2판 기준은 1판의 경로 ③ 미충족 결과를 본 뒤 바뀌었다."""
from __future__ import annotations

import math

Z95 = 1.959963984540054  # 표준정규 0.975 분위수


def wilson(correct: int, n: int, z: float = Z95) -> tuple[float, float]:
    """이항 비율 correct/n 의 Wilson 점수 구간(양측 95%)."""
    if n <= 0 or not 0 <= correct <= n:
        raise ValueError("0 <= correct <= n, n > 0 이어야 한다")
    p = correct / n
    z2 = z * z
    denom = 1 + z2 / n
    centre = p + z2 / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))
    low, high = max(0.0, (centre - margin) / denom), min(1.0, (centre + margin) / denom)
    # 끝값(0건·전부)의 경계는 정확히 0·1 이다(부동소수 오차로 0.9999999999999998 이 되어 1/N = 1 을 놓치지 않게)
    return (0.0 if correct == 0 else low), (1.0 if correct == n else high)


def judge(kind: str, accuracy: float, low: float, high: float, chance: float, near_one: float) -> str:
    """near_one: 하한이 우연 수준보다 크고 a 가 near_one 이상. above_chance: 하한이 우연 수준보다 큼. at_chance: 구간이 우연 수준을 포함."""
    if kind == "near_one":
        return "met" if low > chance and accuracy >= near_one else "not_met"
    if kind == "above_chance":
        return "met" if low > chance else "not_met"
    if kind == "at_chance":
        return "met" if low <= chance <= high else "not_met"
    raise ValueError(f"모르는 판정 종류: {kind}")
