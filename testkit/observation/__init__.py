"""관측 시나리오(O01, O01+)와 비식별 축소 실험(FR-TST-05 발표 전 축소판: AT01 H 대 O0 N=2, AN01).

2판은 1판의 경로 ③ 미충족 결과를 본 뒤 정의를 바꿨다. 기준은 criteria.py 와 docs/observation/criteria.md 에 있다.
결과는 docs/observation/*.json·*.md 로 남기고,
control 의 GET /v1/experiments 가 그 JSON 을 경로 관제 화면의 시험 관측 탭에 보여 준다(실험자 전용, 배너 포함).
  in-process  python -m testkit.observation.experiment            (AT01 축소판, AN01)
  live        python -m testkit.observation.live                  (O01, O01+, 로컬 스택 필요)
  표 변환     python -m testkit.observation.paths                 (경로 비교 결과 → JSON)
  한 번에     bash scripts/observe.sh local
"""
