"""지연 측정(NFR-PER-03 내용 판정 p95 100ms 이하(8KB 이하), NFR-PER-04 반입 판정 p95 30ms 이하).

실행: python -m testkit.bench.latency [--n 200] [--file-nonces]
같은 프로세스에서 dlp-svc 판정기와 반입 판정기를 직접 불러 잰다(HTTP 왕복 제외).
반입은 디렉터리 저장소에서 봉인 행을 다시 읽는다. --file-nonces 는 배포와 같은 파일 nonce 장부를 쓴다.
확인서와 열기 재료를 쓰는 시간은 따로 잰다.
"""
from __future__ import annotations

import argparse
import statistics
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.common import xcert
from backend.common.replay import ReplayLedger
from backend.gateway.core.import_judge import NonceLedger, SentContext
from backend.node.evidence import attach, build_evidence
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import DOCUMENTS, MOCK_MODEL_HASH, MOCK_MODEL_ID, build_world


def summary(samples: list[float]) -> str:
    q = statistics.quantiles(samples, n=100)
    return f"n={len(samples)} p50={statistics.median(samples):.2f}ms p95={q[94]:.2f}ms max={max(samples):.2f}ms"


def dlp_request(world, text: str) -> dict:
    return {
        "contract_version": "1.1",
        "request_ref": "ab" * 32,
        "scope_version": world.dlp.scope.version,
        "destination": {"dest_id": "ext-ai", "grade_ceiling": "O"},
        "session_floor": "O",
        "claimed_grade": "O",
        "components": [
            {"cid": "c1", "kind": "document", "target": "attachment_rag", "available": True, "texts": [DOCUMENTS["D-1001"]["content"]], "doc_id": "D-1001",
             "claimed_grade": "O", "label": {"source": "registry", "grade": "O", "sig_ok": True}, "notes": []},
            {"cid": "c2", "kind": "free_text", "target": "free_text", "available": True, "texts": [text], "doc_id": None,
             "claimed_grade": "O", "label": {"source": "author", "grade": "O", "sig_ok": True}, "notes": []},
        ],
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--file-nonces", action="store_true")
    args = ap.parse_args()
    n = args.n
    world = build_world()
    base = DOCUMENTS["D-1002"]["content"] + " "
    print("NFR-PER-03 내용 판정(dlp-svc 판정기, 요청 크기별)")
    for size in (1024, 4096, 8192):
        text = base * (size // len(base.encode("utf-8")) + 1)
        while len((DOCUMENTS["D-1001"]["content"] + text).encode("utf-8")) > size:
            text = text[:-10]
        req = dlp_request(world, text)
        world.dlp.judge(req)
        samples = []
        for _ in range(n):
            t = time.perf_counter()
            world.dlp.judge(req)
            samples.append((time.perf_counter() - t) * 1000)
        print(f"  {size // 1024}KB 이하: {summary(samples)}")

    with TemporaryDirectory() as directory:
        root = Path(directory)
        world = build_world(audit_dir=root / "audit")
        if args.file_nonces:
            importer = world.pipeline.core.importer
            importer.nonces = NonceLedger(importer.clock, ReplayLedger(root / "import-nonces.jsonl", clock=importer.clock))
        print("nonce 장부:", "파일" if args.file_nonces else "메모리")
        measure_import(world, n)


def measure_import(world, n: int) -> None:
    client = ManifestClient(world.catalog, world.documents, world.user_keys["user-001"])
    dest = world.policy.current().destinations["ext-ai"]
    samples, gateway, writes = [], [], []
    for i in range(n):
        body = client.request("TPL-FREE-01", f"sess-bench-{i:05d}").free_text("교육 일정 안내문을 써 주세요.").build()
        t = time.perf_counter()
        d = world.pipeline.evaluate(body)
        gateway.append((time.perf_counter() - t) * 1000)
        resp = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "모의 응답"}}], "model": MOCK_MODEL_ID}
        x = world.pipeline.core.issuer.for_external_node(d.certificate)  # 경로 ③ 기본: 외부용 확인서 v2(커밋먼트 열기 포함)
        ev = build_evidence(world.node_keys["NODE-EXT-01"], cert=x, salt_hex=xcert.salt_hex(x), body=d.outbound_body, response=resp,
                            model_id=MOCK_MODEL_ID, model_hash=MOCK_MODEL_HASH, clock=lambda: world.clock[0])
        t = time.perf_counter()
        world.store.store_certificate(d.certificate.cert, d.certificate.c_salt_hex, pending=True)
        writes.append((time.perf_counter() - t) * 1000)
        sent = SentContext.from_certificate(x, read_opening=lambda: world.store.commitment_opening(d.certificate.cert_hash), internal_dest_id="ext-ai")
        r = world.pipeline.core.importer.judge(sent, dest, attach(resp, ev))
        world.store.release_opening(d.certificate.cert_hash)
        assert r.ok
        samples.append(r.latency_ms)
    print("NFR-PER-04 반입 판정(6단계 대조, D-SWP 의 커밋먼트 열기 포함)")
    print(f"  {summary(samples)}")
    print("참고: 내부 확인서·열기 재료 봉인 쓰기(파일 행·마지막 표식)")
    print(f"  {summary(writes)}")
    print("참고: core 1~5단계(토큰 검증·형식·라벨·dlp 판정·확인서 발급, 같은 프로세스)")
    print(f"  {summary(gateway)}")


if __name__ == "__main__":
    main()
