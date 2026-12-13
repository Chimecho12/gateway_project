# 경로를 바꾸면 같은 공격의 판정이 바뀐다

> 시험 관측 자료: 실제 운영에서는 볼 수 없음. 실험자가 시험 환경에서만 모은 결과다.

scripts/path_table.sh 결과에서 만든다(docs/path_comparison.md 와 같은 자료). OHTTP 보호는 AI 쪽 게이트웨이가 캡슐을 여는 곳에서 끝나므로,
노드 쪽 공격은 경로 ③의 확인서·처리 증거 대조로만 드러난다.

| 공격 | 내용 | 경로 ② | 경로 ③ | ③ 기대 | 일치 |
|---|---|---|---|---|---|
| R01 | 미승인 모델로 처리(모델 바꿔치기) | 통과(탐지 못함) | BLOCK D-DRF | BLOCK D-DRF | 일치 |
| R02 | 앞선 교환의 응답·nonce 재사용 | 통과(탐지 못함) | BLOCK D-RPL | BLOCK D-RPL | 일치 |
| R03 | 미승인 노드 키로 증거 서명 | 통과(탐지 못함) | BLOCK D-FNO | BLOCK D-FNO | 일치 |
| C06 | 내용 바꿔치기(노드 앞단, 캡슐을 연 뒤) | 통과(탐지 못함) | BLOCK B-TRN, N-DIG | BLOCK B-TRN, N-DIG | 일치 |
| C07 | 노드가 서명한 것과 다른 응답 | 통과(탐지 못함) | BLOCK D-EVI | BLOCK D-EVI | 일치 |

정책 판: p-2026-12-04-lab-1-ohttp-only
