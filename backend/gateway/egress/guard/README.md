# gateway/egress/guard — 송신 검사(TransportGuard, FR-ENC-10, IF-API-11)

egress 가 보내기 직전에 `guarded_check` 로 부른다. 결과가 None(PASS)이면 보내고, 코드가 나오면 보내지 않는다. 검사 모듈이 예외를 내거나 1초 안에 답하지 않거나 정해진 값이 아닌 것을 돌려주면 B-ERR 로 바꾸고 보내지 않는다(실패 시 차단).

| 검사 | 클래스 | 코드 | 상태 |
|---|---|---|---|
| path | `PlaintextDowngradeCheck` | B-PTH | 구현(PC01). `transport.mode = ohttp_required` 인데 평문, 실험 정책 없이 OHTTP 단독, 승인 목록 밖 릴레이, 알 수 없는 경로 |
| key | `KeyPinCheck` | B-KEY | 자리(12/7 뒤 본구현). 정책 `key_pins` 와 키 설정 해시·key_id 대조 |
| idn | `IdentityHygieneCheck` | B-IDN | 구현(FR-CRT-03~09, 부록 9 C3). 캡슐 안 헤더 허용 목록은 `content-type` 과 확인서 운반 헤더 `n2sf-certificate` 뿐이다. 외부용 확인서 v2 가 스키마(DR-SCH-04)·시각 양자화·FR-CRT-04 금지 필드·공용 경계 공개키 링 서명에 맞지 않거나, 확인서 밖에 salt 가 있으면 보내지 않는다(B-IDN). 현행 확인서(O1 구성)는 서명된 실험 정책 `experiments.current_certificate` 이고 경로 ③ 일 때만 `n2sf-salt` 헤더와 내부 확인서를 허용 |

path 는 설정과 무관하게 늘 첫 검사이고 idn 은 늘 마지막 검사다. `N2SF_GUARD_CHECKS` 는 그 사이에 더할 검사(key)를 고른다(기본 `path`, 늘리면 `path,key`). 값이 비었거나 모르는 이름이 있으면 egress 는 기동하지 않는다.
평문(경로 ①)은 정책 묶음 `transport.mode = plain_allowed`(실험 정책)일 때만 허용되고, core 가 판정 기록의 certificate 단계 메모에 "실험 정책 plain_allowed" 를 남긴다.

## 인터페이스

```python
check(ctx, key_config_sha256, policy) -> None | "B-PTH" | "B-KEY" | "B-IDN"
# ctx: {"dest_id", "transport": "plain"|"ohttp-only"|"ohttp", "relay_id", "key_id", "headers": [캡슐 안 헤더 이름...], "experiments": {...},
#       "certificate": 노드로 보낼 확인서, "certificate_profile": "external"|"current", "salt_outside": bool, "boundary_ring": 공용 경계 공개키 링}
# policy: 정책 묶음 transport 칸
await guarded_check(guard, ctx, key_config_sha256, policy, timeout=1.0) -> None | 코드 | "B-ERR"
```

egress `/healthz` 의 `guard` 칸에 켜진 검사 이름이 나온다. 시험: `testkit/scenarios/test_path_control.py`(GD01~GD04), `testkit/scenarios/test_external_certificate.py`(XC06).
