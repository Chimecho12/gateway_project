"""관측 판정 기준(FR-TST-05 발표 전 축소판, O01, O01+).
2판은 1판의 경로 ③ 미충족 결과를 본 뒤 정의를 바꿨다. docs/observation/criteria.md 와 시험에서 대조한다.

다음 판의 정의와 FIXED_AT 은 criteria.md 와 함께 먼저 커밋한다. 측정 결과와 이전 판정 비교는 후속 커밋에 남긴다.

2판(EDITION 2): 기관 식별 필드를 부록 9 조건 C3 와 FR-CRT-04 의 정의에 맞추고(backend.common.observation.inst_fields),
1판으로 센 값(inst_fields_prev)을 같은 표의 '이전 기준' 열로 함께 적는다. FR-TST-05 의 O1·O2 판정 기준을 더했다.
통계·시드·표본 수는 1판과 같다.
"""
from __future__ import annotations

EDITION = 2
FIXED_AT = "2026-12-04T14:24+09:00"
PREVIOUS = {"edition": 1, "fixed_at": "2026-12-04"}
SEED = 20261207
INSTITUTIONS = 2  # N. 우연 수준은 1/N
TRAIN_PER_INSTITUTION = 40  # 귀속자(노드 운영자)가 미리 보는 기관별 요청 수
TEST_PER_INSTITUTION = 60  # 판정에 쓰는 기관별 요청 수(n = N × 60)
NEAR_ONE = 0.9

# 구성: (판정 종류, 기대 문구, 기준 문구)
AT01 = {
    "H": ("near_one", "1에 가까움", "Wilson 95% 하한 > 1/N, a ≥ 0.9"),
    "O0": ("at_chance", "1/N 근처", "Wilson 95% 구간이 1/N 을 포함"),
}
AN01 = ("near_one", "a ≈ 1(조건 C3 위반이면 이점이 사라짐)", "Wilson 95% 하한 > 1/N, a ≥ 0.9")
# 2판에서 더함: 경로 ③ 의 확인서 구성 비교. 기관 2곳이 같은 공용 경계 키·같은 릴레이·같은 OHTTP 키 설정을 쓴다.
FR_TST_05 = {
    "O1": ("above_chance", "1에 가까움(부록 7 AT01)", "Wilson 95% 하한 > 1/N"),
    "O2": ("at_chance", "1/N 근처", "Wilson 95% 구간이 1/N 을 포함"),
}
LATER = ["AT02", "AT03", "LK01", "AN02", "AN03", "AN04", "AN05"]

O01_REQUESTS_PER_PATH = 3
O01_EXPECT = {
    "plain": "중계자가 평문을 봄(릴레이 평문 보임 ≥ 1)",
    "ohttp-only": "릴레이는 암호문(평문 보임 0), 노드의 기관 식별 필드 0",
    "ohttp": "릴레이는 암호문(평문 보임 0), 노드의 기관 식별 필드 0",
}
O01PLUS_SAMPLES = 5
O01PLUS_EXPECT = {"plain": "중계자가 평문을 봄(노출 = 표본 수)", "ohttp-only": "노출 0건", "ohttp": "노출 0건"}

# 2판의 기관 식별 필드에서 세지 않는 것(모든 기관이 같은 값이거나 운반 수단 자체)
NOT_COUNTED = ("certificate.boundary_kid", "header.n2sf-certificate")

# 발표 뒤 시험(FR-TST-05 의 AT02·AT03·LK01·AN02~AN05, O03). 2판 기준·시드는 그대로 두고 이 절만 더했다(testkit/observation/later.py).
# 같은 단계 커밋에 기준과 측정이 함께 들어갔다(측정 전에 이 값을 고정했다: criteria.md '발표 뒤 시험' 절).
LATER_FIXED_AT = "2026-12-12T10:00+09:00"
LATER_N = 5  # 합성 기관 A~E
LATER_TRAIN = 40
LATER_TEST = 60
AT03_N = (1, 2, 5)
LINK_MARGIN = 0.05  # LK01: |AUC(O2) − AUC(내용 기준선)| 허용폭
LATER_CRITERIA = {
    "AT02": ("below_h", "a(O2) < a(H), 차이를 보고", "확정 미탐 표본에서 a(O2) < a(H)"),
    "AT03": ("at_chance", "중립 a ≈ 1/N", "N 마다 Wilson 95% 구간이 1/N 을 포함"),
    "O03": ("at_chance", "노드 기록만으로 기관 A·B 구분 불가", "Wilson 95% 구간이 1/2 을 포함"),
    "LK01": ("link_baseline", "O2 의 연결 AUC 가 내용 기준선 수준", "|AUC(O2) − AUC(내용)| ≤ 0.05"),
    "AN02": ("link_one", "연결 AUC ≈ 1(C3 위반)", "AUC ≥ 0.9"),
    "AN03": ("link_one", "세션 안 연결 AUC ≈ 1(경계 사례)", "AUC ≥ 0.9"),
    "AN04": ("near_one", "a ≈ 1(C2 위반)", "Wilson 95% 하한 > 1/N, a ≥ 0.9"),
    "AN05": ("near_one", "a ≈ 1(C1 위반, 공모 모사)", "Wilson 95% 하한 > 1/N, a ≥ 0.9"),
}
