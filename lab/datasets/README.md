# lab/datasets

| 경로 | 용도 | 비고 |
|---|---|---|
| `registry_source.json`, `documents/`, `public_texts.json` | 기존 22건 시나리오·단위 시험이 쓰는 자료 | 바꾸지 않는다 |
| `corpus/` | 합성 자료 묶음 DS-LAB-1(FR-LAB-10). O 30건, S 20건, C 10건 | 가상 기관·가상 인물(가명)·가상 법인((가상) 표시)만 쓴다 |
| `corpus/labels/<doc_id>.label.json` | 문서별 등급 표지 | 아래 형식 |
| `corpus/index.json` | 목록과 등급별 건수 | |
| `templates/` | 자료용 템플릿 6종(영어 시연 1종 포함)과 슬롯 타입 | 시나리오 카탈로그(`backend/catalog/data`)와 따로 둔다 |
| `attachments/` | 테스트 모드 업무 단말의 📎 첨부용 등급별 예시 파일(O·S·C 각 2건, txt·csv·md) | 등록부에 넣지 않는다. 판정 규칙은 `attachments/README.md` |
| `institutions.py` | 비식별 실험 자료(FR-LAB-11): 합성 기관 A~E(교통·보건·교육·환경·재난안전) 기관당 공개 30건·S 원문 20건, S 원문 변형 5종(그대로·숫자·용어·순서·요지). 시드 20261207 로 코드가 만든다(파일 없음) | 실제 기관·인물이 아니다. 결과에는 글 대신 해시(`digest`)만 남긴다. 쓰는 곳: `testkit/observation/later.py` |

## 등급 표지 형식(label v1)

```json
{"label_version": "1", "doc_id": "DS-S-001", "file": "S/DS-S-001_내부검토.txt",
 "content_sha256": "<정규화 본문 SHA-256>", "grade": "S",
 "basis": {"law": "정보공개법 제9조제1항제5호", "detail": "의사결정 과정의 내부 검토"},
 "classifier": "CLS-LAB-DATASET", "classified_at": "2026-12-04T00:00:00+09:00", "signature": null}
```

- `content_sha256` 은 `RegistryStore.content_hash`(줄바꿈·공백 정규화 뒤 SHA-256)와 같다.
- `signature` 는 저장소에서 비워 둔다. 등록부에 넣을 때 `lab/tools/provision.py` 가 분류자 키(CLS-001)로 서명하는 것과 같은 방식으로 서명한다. 비밀 키는 저장소에 두지 않는다.
- 근거(basis)는 실습용 예시다. 실제 분류는 기관 분류 기준을 따른다.

## 다시 만들기

본문을 바꾸면 표지의 `content_sha256` 을 다시 계산해야 한다. 검사는 `pytest testkit/scenarios/test_serving.py -k dataset` 이다.
