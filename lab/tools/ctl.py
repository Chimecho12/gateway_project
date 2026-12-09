"""릴레이·노드 제어 도구. 해당 VM(컨테이너) 안에서 자기 자신(127.0.0.1)에게만 명령한다(FR-OPS-06).

경계 서비스·대시보드는 외부 VM 을 제어하지 않는다. 훅 전환은 실험자가 이 도구로만 한다.
사용: python -m lab.tools.ctl relay mode tamper_request
      python -m lab.tools.ctl relay observed        중계자가 본 것(요약)
      python -m lab.tools.ctl relay obs             시험 관측 기록 v1(실제 운영에서는 볼 수 없음)
      python -m lab.tools.ctl relay clear
      python -m lab.tools.ctl node mode model_swap  R01 | stale_replay R02 | foreign_key R03 | skip_precheck R04
      python -m lab.tools.ctl node modes            노드 훅 목록
      python -m lab.tools.ctl node uncertified on    경로 ② 실험 때만(끝나면 off)
      python -m lab.tools.ctl node keys show         OHTTP 키 설정 게시값(공개 값): key_id=N config_sha256=<hex>
      python -m lab.tools.ctl node keys rotate       PC03: 새 key_id 로 키 설정 교체(게시값이 바뀜, 앞선 키도 열기에는 씀)
      python -m lab.tools.ctl node keys reset        provision 키로 되돌림(교체한 키는 메모리에만 있다)
      python -m lab.tools.ctl node state
"""
from __future__ import annotations

import json
import os
import sys

from backend.common import http as safe_http

PORTS = {"relay": int(os.environ.get("N2SF_RELAY_PORT", "8082")), "node": int(os.environ.get("N2SF_NODE_PORT", "8083"))}


def main() -> None:
    if len(sys.argv) < 3 or sys.argv[1] not in PORTS:
        print(__doc__)
        sys.exit(2)
    target, cmd = sys.argv[1], sys.argv[2]
    base = f"http://127.0.0.1:{PORTS[target]}/admin"
    if cmd == "mode" and len(sys.argv) == 4:
        r = safe_http.post(f"{base}/mode/{sys.argv[3]}")
        print(f"{target} 모드: {r.json().get('mode', r.json())}")
        sys.exit(0 if r.status_code == 200 else 1)
    elif cmd == "clear":
        safe_http.post(f"{base}/clear")
        print("관찰 기록을 비웠습니다.")
    elif cmd == "uncertified" and target == "node" and len(sys.argv) == 4:
        r = safe_http.post(f"{base}/uncertified/{sys.argv[3]}")
        print(f"노드 확인서 없는 요청 처리(경로 ②): {r.json()}")
        sys.exit(0 if r.status_code == 200 else 1)
    elif cmd == "keys" and target == "node" and len(sys.argv) == 4 and sys.argv[3] in ("show", "rotate", "reset"):
        if sys.argv[3] == "show":
            r = safe_http.get(f"{base}/state")
            info = r.json().get("ohttp_keys") if r.status_code == 200 else None
        else:
            r = safe_http.post(f"{base}/keys/{sys.argv[3]}")
            info = r.json() if r.status_code == 200 else None
        if not info:
            print(f"키 설정 정보 없음({r.status_code}): 외부 노드에서만 쓴다")
            sys.exit(1)
        print(f"key_id={info['key_id']} config_sha256={info['config_sha256']}")  # 공개 값(키 설정 해시)만
    elif cmd == "modes" and target == "node":
        for name, desc in safe_http.get(f"{base}/state").json()["modes"].items():
            print(f"{name:<16} {desc}")
    elif cmd == "obs":
        data = safe_http.get(f"{base}/observed").json()
        print(f"[{data['banner']}] {data['observer_id']}")
        for o in data["records"][-10:]:
            print(json.dumps(o, ensure_ascii=False))
    elif cmd == "observed" and target == "relay":
        state = safe_http.get(f"{base}/state").json()
        print(f"현재 모드: {state['mode']}")
        for o in state["observed"][-5:]:
            seen = o["readable_text_seen"]
            print(f"- 경로 {o['path']:<5} {o['bytes']:>5}바이트  앞부분(16진수) {o['first_bytes_hex']}")
            print(f"  중계자가 읽은 글자: {seen!r}" if seen else "  중계자가 읽은 글자: 없음(암호문)")
    else:
        print(json.dumps(safe_http.get(f"{base}/state").json(), ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
