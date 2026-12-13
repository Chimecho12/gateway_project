# 경로 비교표(FR-TST-03)

`bash scripts/path_table.sh local` 이 만든다. 같은 공격을 경로 ②(OHTTP 단독, 실험 정책)와 경로 ③(OHTTP + 게이트웨이)에서 실행했다.
②는 캡슐 구간만 보호하므로 노드 쪽 공격을 알아채지 못하고, ③은 확인서와 처리 증거 대조로 탐지한다(OHTTP 보호가 끝나는 곳).
원문은 싣지 않는다. 코드는 판정 코드 사전(GET /v1/codes)과 같다.

| 공격 | 내용 | 노드 훅 | 경로 ② 결과 | 경로 ③ 결과 | ③ 기대 | 일치 |
|---|---|---|---|---|---|---|
| R01 | 미승인 모델로 처리(모델 바꿔치기) | `model_swap` | 통과(탐지 못함) | BLOCK D-DRF + 목적지 정지(PC02) | BLOCK D-DRF | 일치 |
| R02 | 앞선 교환의 응답·nonce 재사용 | `stale_replay` | 통과(탐지 못함) | BLOCK D-RPL | BLOCK D-RPL | 일치 |
| R03 | 미승인 노드 키로 증거 서명 | `foreign_key` | 통과(탐지 못함) | BLOCK D-FNO + 목적지 정지(PC02) | BLOCK D-FNO | 일치 |
| C06 | 내용 바꿔치기(노드 앞단, 캡슐을 연 뒤) | `tamper_body` | 통과(탐지 못함) | BLOCK B-TRN, N-DIG | BLOCK B-TRN, N-DIG | 일치 |
| C07 | 노드가 서명한 것과 다른 응답 | `swap_response` | 통과(탐지 못함) | BLOCK D-EVI | BLOCK D-EVI | 일치 |

정책 판: p-2026-12-04-lab-1-ohttp-only
