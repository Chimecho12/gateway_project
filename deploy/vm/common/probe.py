"""도달 확인(다중 VM 가이드 1-6). 기본은 포트 9 에 연결해 보고 거부 응답이라도 오면 닿음, 시간 초과·경로 없음이면 막힘.

어느 컨테이너에서나 돈다. 읽기 전용 컨테이너에는 파일을 복사하지 않고 표준 입력으로 넘긴다:
  docker compose exec -T <서비스> python3 - 10.10.1.10 10.20.1.20 ... < deploy/vm/common/probe.py
주소에 :포트 를 붙이면 그 포트로 시도한다(예: 10.0.2.15:22, 192.168.60.10:8087). 결과만 출력하고 아무것도 보내지 않는다.
대상들은 동시에 시도하고(막힘마다 2초씩 기다리지 않게) 결과는 인자 순서대로 출력한다.
"""
import socket
import sys
from concurrent.futures import ThreadPoolExecutor


def probe(target: str) -> str:
    ip, _, port = target.partition(":")
    s = socket.socket()
    s.settimeout(2)
    try:
        s.connect((ip, int(port or 9)))
        r = "닿음"
    except ConnectionRefusedError:
        r = "닿음"
    except OSError:
        r = "막힘"
    finally:
        s.close()
    return f"{target:<21} {r}"


if __name__ == "__main__":
    with ThreadPoolExecutor(max_workers=16) as pool:
        for line in pool.map(probe, sys.argv[1:]):
            print(line)
