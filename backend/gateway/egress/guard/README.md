# gateway/egress/guard — 송신 검사(TransportGuard, FR-ENC-10, IF-API-11)

egress 가 보내기 직전에 `guarded_check` 로 부른다. 결과가 None(PASS)이면 보내고, 코드가 나오면 보내지 않는다. 검사 모듈이 예외를 내거나 1초 안에 답하지 않거나 정해진 값이 아닌 것을 돌려주면 B-ERR 로 바꾸고 보내지 않는다(실패 시 차단).

| 검사 | 클래스 | 코드 | 상태 |
|---|---|---|---|
| path | `PlaintextDowngradeCheck` | B-PTH | 구현(PC01). `transport.mode = ohttp_required` 인데 평문, 실험 정책 없이 OHTTP 단독, 승인 목록 밖 릴레이, 알 수 없는 경로 |
| key | `KeyPinCheck` | B-KEY | 구현(FR-ENC-05, PC03). 경로 ②·③ 에서 이번 요청에 쓸 키 설정(egress 가 릴레이를 거쳐 받은 노드 게시값 `GET /ohttp-keys`)의 key_id·SHA-256 이 정책 `transport.key_pins` 의 목적지 핀과 다르면, 키 설정이 없거나 목적지 핀이 없으면 B-KEY 로 판정하고 보내지 않는다. 핀 갱신은 경로 관제의 핀 갱신 제안(update_pin) → control 정책 초안 → 2인 승인(작성자 ≠ 승인자) → 관리 PC 도구(`lab.tools.policy pin-proposal --dest ext-ai`)가 서명한 새 정책 판으로만 한다(D3) |
| idn | `IdentityHygieneCheck` | B-IDN | 구현(FR-ENC-04, FR-CRT-03~09, 부록 9 C3, PC04). 캡슐 안 헤더 허용 목록은 `content-type` 과 확인서 운반 헤더 `n2sf-certificate` 뿐이다(authorization·cookie·기관 식별 헤더·user-agent 는 모두 밖). 외부용 확인서(xcert_version "1", 분석서 4.6.2)가 스키마(DR-SCH-04)·시각 양자화·FR-CRT-04 금지 필드·공용 경계 공개키 링 서명에 맞지 않거나, 확인서 밖에 salt 가 있으면 보내지 않는다. 현행 확인서(O1 구성)는 서명된 실험 정책 `experiments.current_certificate` 이고 경로 ③ 일 때만 `n2sf-salt` 헤더와 내부 확인서를 허용 |

path → key → idn 셋 다 설정과 무관하게 늘 들어간다(D1 에서 key 를 기본으로 켰다). `N2SF_GUARD_CHECKS` 는 예전 설정과의 호환용이며 값이 비었거나 모르는 이름이 있으면 egress 는 기동하지 않는다. 핀은 provision 과 `lab.tools.policy` 가 등록 때 받은 공용 게시값 사본(`egress/ohttp_key_config.json`)으로 채우므로 같은 provision 에서 나온 모든 환경에서 맞는다.
egress 는 경로·식별 위생 검사(`without_key(guard)`)를 먼저 하고, 통과한 경로 ②·③ 요청만 게시값을 받아 전체 검사를 한다. 그래서 B-PTH·B-IDN 으로 막히는 요청은 밖으로 아무것도 보내지 않는다.
평문(경로 ①)은 정책 묶음 `transport.mode = plain_allowed`(실험 정책)일 때만 허용되고, core 가 판정 기록의 certificate 단계 메모에 "실험 정책 plain_allowed" 를 남긴다.

## 인터페이스

```python
check(ctx, key_config_sha256, policy) -> None | "B-PTH" | "B-KEY" | "B-IDN"
# ctx: {"dest_id", "transport": "plain"|"ohttp-only"|"ohttp", "relay_id", "key_id"(쓸 키 설정의 key_id), "headers": [캡슐 안 헤더 이름...],
#       "experiments": {...}, "certificate": 노드로 보낼 확인서, "certificate_profile": "external"|"current", "salt_outside": bool,
#       "boundary_ring": 공용 경계 공개키 링}
# policy: 정책 묶음 transport 칸
await guarded_check(guard, ctx, key_config_sha256, policy, timeout=1.0) -> None | 코드 | "B-ERR"
without_key(guard) -> key 를 뺀 검사
```

egress `/healthz` 의 `guard` 칸에 켜진 검사 이름이, `key_posting` 칸에 마지막으로 받은 게시값(key_id, SHA-256)이 나온다. 시험: `testkit/scenarios/test_path_control.py`(GD01~GD04), `testkit/scenarios/test_transport_hygiene.py`(TH 계열), `testkit/scenarios/test_external_certificate.py`(XC06).
