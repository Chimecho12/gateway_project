"""사후 표본 감사(DeepProve, FR-DPA·DPS·DPD·DPL·DPC·DPV 의 게이트웨이 쪽). README.md 참고.

흐름: 응답을 보낸 뒤(core BackgroundTasks) AuditSampler 가 표본을 고르고 → DpSampleStore 에 표본마다 봉인 →
BundleExporter 가 결속을 다시 확인하고 서명·age 암호화한 묶음을 outbox 에 둠 → (팀 PC 가 증명·검증) →
ResultImporter 가 inbox 결과의 서명·스키마·대기 상태를 보고 판정 기록에 첨부, 집계·제안, 평문 삭제.
실시간 판정(9단계)은 바꾸지 않는다. 감사 코드는 backend.common.codes_audit 의 별도 사전이다.
"""
