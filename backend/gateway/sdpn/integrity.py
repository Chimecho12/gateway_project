"""응답 무결성 요약(관제용). AI 응답 한 건이 거친 확인을 층별로 판정 기록에서 뽑는다.

층과 담당 장치(무엇을 확인하는가)
  certificate  확인서: 게이트웨이가 서명한 확인서를 붙여 보냈는가. 노드는 확인서를 검증하기 전에는 추론하지 않는다
  transport    전송 구간: 외부는 OHTTP 캡슐(중계자 변조 T-REQ·T-RES, 망 T-NET), 목적지 키 고정(B-KEY). 내부는 기관 안 mTLS
  precheck     노드 사전 확인: 확인서 서명(N-SIG)·본문 해시(N-DIG)·재전송(N-RPL)·시한(N-EXP) 등
  evidence     처리 증거 6단계 대조(import_judge): 존재·형식 → 승인 키 서명 → 승인 모델 → 확인서·본문 결속 → nonce·시한 → 응답 해시
모두 요청마다 실시간으로 판정하고, 실패하면 응답을 업무망으로 넘기지 않는다.

여기 없는 것
  - DeepProve 사후 표본 감사: 응답을 보낸 뒤 따로 돌고(표본·팀 PC 증명) 판정을 바꾸지 않는다. SdpnState.audit_event 가
    요청 참조값 없이 집계·이벤트로만 남긴다(표본별 열람은 감사자 역할, NFR-DPS-02).
  - 질의·응답의 학습 사용 여부: 어느 층도 확인하지 않는다(범위 밖).
원문·확인서 본문·증거 본문은 담지 않는다. 확인서 해시는 앞 12자만.
"""
from __future__ import annotations

EVIDENCE_STEPS = 6
EVIDENCE_STEP_KO = ("증거 존재·형식", "승인 키 서명", "승인 모델", "확인서·본문 결속", "nonce·시한", "응답 해시")
TRANSPORT_FAIL = frozenset({"T-REQ", "T-RES", "T-NET", "B-KEY"})
PRECHECK_FAIL = frozenset({"N-SIG", "N-DST", "N-GRD", "N-EXP", "N-RPL", "N-DIG"})
LAYERS = ("certificate", "transport", "precheck", "evidence")


def _layer(result: str, codes=()) -> dict:
    return {"result": result, "codes": sorted(codes)}


def integrity_view(record: dict, *, via_ohttp: bool, simulated: bool = False) -> dict | None:
    """판정 기록(build_record 형식) → 층별 결과. AI 로 보내지 않은 요청(송신 전 차단·목적지 정지)은 None."""
    if not isinstance(record, dict) or not record.get("dest_id"):
        return None
    stages = {s.get("stage"): s for s in record.get("stages") or [] if isinstance(s, dict)}
    send = stages.get("send") or {}
    sres = send.get("result")
    scodes = set(send.get("codes") or [])
    if sres in (None, "not_reached"):
        return None
    if sres == "pass":
        transport, precheck = _layer("pass"), _layer("pass")
    elif scodes & PRECHECK_FAIL:
        transport, precheck = _layer("pass"), _layer("block", scodes)
    elif scodes & (TRANSPORT_FAIL | {"B-TRN"}):
        transport, precheck = _layer("block", scodes), _layer("not_reached")
    else:  # 목적지 정지(B-APV)·경로 검사(B-PTH) 등: 보내지 않았으므로 확인할 응답이 없다
        return None

    cert_hash = record.get("cert_hash")
    cstage = stages.get("certificate") or {}
    certificate = {"result": cstage.get("result") or ("pass" if cert_hash else "skipped"),
                   "ref": cert_hash[:12] if isinstance(cert_hash, str) else None}

    imp = (record.get("detail") or {}).get("import")
    istage = stages.get("import") or {}
    if isinstance(imp, dict):
        ok = bool(imp.get("ok"))
        step = int(imp.get("step") or 0)
        evidence = {"result": "pass" if ok else "block", "steps_passed": EVIDENCE_STEPS if ok else max(0, step - 1),
                    "failed_step": None if ok else step, "code": imp.get("code"), "detail": imp.get("detail"),
                    "model_id": imp.get("model_id"), "node_kid": imp.get("node_kid")}
    else:  # 실험 경로(확인서 없음)는 skipped, 송신에서 막혔으면 not_reached
        evidence = {"result": istage.get("result") or "not_reached", "steps_passed": 0, "failed_step": None, "code": None,
                    "detail": istage.get("note"), "model_id": None, "node_kid": None}
    evidence["steps_total"] = EVIDENCE_STEPS
    return {"channel": "ohttp" if via_ohttp else "internal", "path_mode": record.get("path_mode"), "certificate": certificate,
            "transport": transport, "precheck": precheck, "evidence": evidence, "simulated": bool(simulated)}


def failed_layer(view: dict | None) -> tuple[str, dict] | None:
    """처음 실패한 층(transport → precheck → evidence)과 그 결과. 실패가 없으면 None."""
    if not isinstance(view, dict):
        return None
    for name in ("transport", "precheck", "evidence"):
        layer = view.get(name) or {}
        if layer.get("result") == "block":
            return name, layer
    return None
