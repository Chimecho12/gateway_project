"""중계자·노드가 본 것 요약(시험 관측 기록, 실제 운영에서는 볼 수 없음). n2sf-vm.sh observe 가 relay·node 컨테이너에 표준 입력으로 넘긴다:
  docker compose exec -T relay python3 - relay 8082 [최근 N건] < deploy/vm/common/observe.py
읽기 전용 컨테이너라 파일을 복사하지 않는다. 자기 자신(127.0.0.1)의 /admin/observed 만 읽는다(FR-OPS-06).
출력: 사람이 읽는 요약 몇 줄 + 마지막 줄 'N2SF-OBSERVE {json}'(PC 도구·리허설이 읽는다). 내용 원문은 출력하지 않는다.
"""
import json
import sys
import urllib.request


def summarize(records: list, observer: str) -> dict:
    n = len(records)
    plain = sum(1 for r in records if r.get("plaintext_visible"))
    types: dict = {}
    for r in records:
        ct = r.get("content_type") or "-"
        types[ct] = types.get(ct, 0) + 1
    fields = sorted({f for r in records for f in (r.get("inst_fields") or [])})
    field_hits = sum(len(r.get("inst_fields") or []) for r in records)
    return {"observer": observer, "records": n, "plaintext_visible": plain, "content_types": types,
            "inst_field_names": fields, "inst_field_hits": field_hits,
            "ciphertext_only": n > 0 and plain == 0 and field_hits == 0}


def main() -> int:
    observer = sys.argv[1] if len(sys.argv) > 1 else "relay"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8082
    last = int(sys.argv[3]) if len(sys.argv) > 3 else 20
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/admin/observed", timeout=5) as r:
        data = json.loads(r.read().decode("utf-8"))
    records = list(data.get("records") or [])[-last:]
    s = summarize(records, observer)
    print(f"[{data.get('banner', '')}] 관측자 {observer} 최근 {s['records']}건")
    for ct, k in sorted(s["content_types"].items()):
        print(f"  내용 형식 {ct}: {k}건")
    print(f"  읽을 수 있는 글자가 보인 건: {s['plaintext_visible']}건")
    print(f"  기관 식별 필드: {s['inst_field_hits']}회 ({', '.join(s['inst_field_names']) or '없음'})")
    if s["records"] == 0:
        print("  판단: 본 것이 없다(요청을 한 번 보낸 뒤 다시 본다)")
    elif s["ciphertext_only"]:
        print("  판단: 암호문만 보였다(내용·기관 식별 필드 없음)")
    elif observer == "node" and s["inst_field_hits"] == 0:
        # 노드는 답을 만들려면 내용을 풀어 봐야 한다. 노드에서 볼 것은 기관 식별 필드가 없는지다
        print("  판단: 내용은 보였고(노드는 답을 만들려면 풀어 본다) 기관 식별 필드는 없다")
    else:
        print("  판단: 기관 식별 필드 또는 내용이 보였다(경로 ② 실험·평문 경로 시나리오 뒤이면 기대대로. observe <relay|node> clear 뒤 다시 본다)")
    print("N2SF-OBSERVE " + json.dumps(s, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
