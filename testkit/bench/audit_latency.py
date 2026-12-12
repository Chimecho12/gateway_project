"""사후 표본 감사 켬·끔 응답 지연 비교(NFR-DPP-03: 켬이 끔보다 5% 이내).

실행: python -m testkit.bench.audit_latency [--n 200]
같은 프로세스에서 core 파이프라인(9단계 + 노드 처리 흐름, 감사용 모의 GPT-2)을 켬·끔 번갈아 부르고, 응답까지의 시간(handle)을 잰다.
켬은 노드가 생성 메타데이터(n2sf_gen)를 내고 core 가 감사 재료를 싣는 경우다. 표본 처리(선정·봉인·묶음 내보내기)는 실제 서비스에서
응답을 보낸 뒤(BackgroundTasks) 하므로 응답 지연에 들어가지 않는다. 그 비용은 따로 잰다(표본 강제 모드, 모든 요청을 표본으로).
"""
from __future__ import annotations

import argparse
import statistics
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.audit.sampler import AuditMaterial
from testkit.audit.harness import AuditLab


def summary(samples: list[float]) -> dict:
    q = statistics.quantiles(samples, n=100)
    return {"n": len(samples), "p50": round(statistics.median(samples), 3), "p95": round(q[94], 3), "mean": round(statistics.fmean(samples), 3)}


def measure(n: int) -> dict:
    with TemporaryDirectory() as tmp:
        lab = AuditLab(Path(tmp), config={"enabled": True, "rate": 0.0, "daily_cap": 9999, "retention_days": 7, "window_n": 20})
        on, off, after = [], [], []
        for i in range(10):  # 데우기
            lab.run(f"sess-lat-w{i:03d}", gen_meta=i % 2 == 0)
        for i in range(n):
            for meta in ((True, False) if i % 2 == 0 else (False, True)):  # 순서 치우침을 줄인다
                t = time.perf_counter()
                out = lab.run(f"sess-lat-{i:04d}-{int(meta)}", gen_meta=meta)
                ms = (time.perf_counter() - t) * 1000
                assert out.action == "PASS"
                (on if meta else off).append(ms)
                if meta:
                    t = time.perf_counter()
                    lab.service.after_response(AuditMaterial(**out.audit_material))
                    after.append((time.perf_counter() - t) * 1000)
        s_on, s_off = summary(on), summary(off)
        return {"on": s_on, "off": s_off, "ratio_p50": round(s_on["p50"] / s_off["p50"], 4), "ratio_mean": round(s_on["mean"] / s_off["mean"], 4),
                "after_response": summary(after), "sampled": lab.service.sampler.counts["sampled"]}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--n", type=int, default=200)
    args = ap.parse_args()
    r = measure(max(2, min(args.n, 4000)))
    print(f"끔  응답(ms): {r['off']}")
    print(f"켬  응답(ms): {r['on']}")
    print(f"켬/끔 p50 {r['ratio_p50']} · 평균 {r['ratio_mean']} (기준 1.05 이하)")
    print(f"응답 뒤 표본 처리(ms, 응답 지연 밖): {r['after_response']} · 표본 {r['sampled']}건")
    return 0 if r["ratio_p50"] <= 1.05 else 1


if __name__ == "__main__":
    raise SystemExit(main())
