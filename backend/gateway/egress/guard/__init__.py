"""송신 경로 검사(TransportGuard, FR-ENC-10, IF-API-11).

egress 가 보내기 직전에 check 를 부른다. 결과가 None(PASS)이면 보내고, 코드면 보내지 않는다.
모듈 오류·시간 초과·이상한 반환값이면 보내지 않는다(guarded_check 가 B-ERR 로 바꾼다, 실패 시 차단).

  check(ctx, key_config_sha256, policy) -> None | "B-PTH" | "B-KEY" | "B-IDN"
    ctx: {"dest_id", "transport"("plain"|"ohttp-only"|"ohttp"), "relay_id", "key_id", "headers": [캡슐 안 헤더 이름...],
          "experiments"?: 정책 묶음 experiments 칸,
          "certificate"?: 노드로 보낼 확인서, "certificate_profile"?: external|current, "salt_outside"?: 확인서 밖 salt 유무,
          "boundary_ring"?: 공용 경계 공개키 링(KeyRing)}
    key_config_sha256: 이번 요청에 쓸 OHTTP 키 설정(egress 가 릴레이를 거쳐 받은 노드 게시값)의 SHA-256(없으면 None)
    policy: 정책 묶음 transport 칸(dict)

검사(순서대로, 처음 나온 코드를 돌려준다)
  path  PlaintextDowngradeCheck  B-PTH  transport.mode = ohttp_required 인데 평문(PC01),
                                        실험 정책 없이 OHTTP 단독, 승인 목록 밖 릴레이·주(primary)가 아닌 릴레이(예비로의 전환은
                                        서명된 새 판으로만, GOV-POL-03), 주 릴레이가 하나가 아닌 정책, 알 수 없는 경로.
                                        릴레이 이름은 별칭을 맞춰 비교한다(relay-lab-1 = relay-a, backend.common.relays)
  key   KeyPinCheck              B-KEY  경로 ②·③ 에서 정책 key_pins 의 목적지 핀(key_id·config_sha256)과 쓸 키 설정이 다르거나,
                                        키 설정이 없거나, 그 목적지 핀이 없으면(FR-ENC-05, PC03, RFC 9458 3절)
  idn   IdentityHygieneCheck     B-IDN  캡슐 안 헤더 허용 목록(content-type, n2sf-certificate)과 외부용 확인서 검사(FR-CRT-03~08, FR-ENC-04, PC04):
                                        허용 목록 밖 헤더(authorization·cookie·기관 식별 헤더·user-agent 포함), FR-CRT-04 금지 필드,
                                        외부용 스키마·시각 양자화 위반, 공용 경계 링 밖 키(기관별 키·기관 확인서 키) 서명, 확인서 밖 salt.
                                        현행 확인서(O1)는 서명된 실험 정책 experiments.current_certificate 이고 경로 ③ 일 때만
                                        n2sf-salt 헤더와 내부 확인서 스키마를 허용
검사 구성(R2-M3, D1): path → key → idn 셋 다 설정과 무관하게 늘 들어간다. N2SF_GUARD_CHECKS 는 예전 설정과의 호환용이며
값이 비었거나 모르는 이름이 있으면 from_env 가 ValueError 를 내고 egress 는 기동하지 않는다(lab/services/egress_app.py 는
모듈을 읽을 때 만든다). 핀은 provision·lab.tools.policy 가 등록 때 받은 공용 게시값 사본(egress/ohttp_key_config.json)으로 채우므로
같은 provision 에서 나온 모든 환경(로컬, Docker, 다중 VM 모의, VM 별 상태 나누기, 리허설 모의, 모델 바꾸기)에서 맞는다.
without_key(guard) 는 key 를 뺀 검사(egress 가 게시값을 받으러 나가기 전에 경로·식별 위생으로 먼저 거른다)다.
평문 허용은 정책 묶음 transport.mode = plain_allowed(실험 정책)일 때만이며, core 가 판정 기록 단계 메모에 남긴다.
"""
from __future__ import annotations

import asyncio
import os
from typing import Protocol

from backend.common import relays as relay_rules
from backend.common import xcert
from backend.common.schema import errors as schema_errors

CODES = ("B-PTH", "B-KEY", "B-IDN")
TRANSPORTS = ("plain", "ohttp-only", "ohttp")
IDENTIFYING_HEADERS = ("authorization", "cookie", "x-n2sf-terminal-id", "x-forwarded-for", "forwarded", "x-real-ip", "x-api-key", "user-agent")


class TransportGuard(Protocol):
    def check(self, ctx: dict, key_config_sha256: str | None, policy: dict) -> str | None: ...


class PassThroughGuard:
    """검사 없음(시험에서 비교용)."""

    def check(self, ctx: dict, key_config_sha256: str | None, policy: dict) -> str | None:
        return None


class PlaintextDowngradeCheck:
    name = "path"

    def check(self, ctx: dict, key_config_sha256: str | None, policy: dict) -> str | None:
        transport = ctx.get("transport")
        if transport not in TRANSPORTS:
            return "B-PTH"
        if transport == "plain" and policy.get("mode") != "plain_allowed":
            return "B-PTH"  # ohttp_required 또는 알 수 없는 모드면 평문을 막는다(PC01)
        experiments = ctx.get("experiments")
        if transport == "ohttp-only" and isinstance(experiments, dict) and not experiments.get("ohttp_only", False):
            return "B-PTH"
        relays = relay_rules.relays_of(policy)
        if relays:
            main = relay_rules.primary(policy)
            if main is None or relay_rules.canonical(ctx.get("relay_id")) != main.relay_id:
                return "B-PTH"  # 승인 목록 밖, 예비(전환 승인·서명 전), 주가 하나가 아닌 정책
        return None


class KeyPinCheck:
    """키 설정 핀 확인(FR-ENC-05, PC03). 모르는 것은 보내지 않는다: 핀이 없거나 키 설정이 없으면 B-KEY."""

    name = "key"

    def check(self, ctx: dict, key_config_sha256: str | None, policy: dict) -> str | None:
        if ctx.get("transport") == "plain":
            return None  # 평문 경로는 키 설정을 쓰지 않는다(평문 허용 여부는 path 검사)
        pins = [p for p in policy.get("key_pins", []) if isinstance(p, dict) and p.get("dest_id") == ctx.get("dest_id")]
        if len(pins) != 1 or key_config_sha256 is None:
            return "B-KEY"
        pin = pins[0]
        if pin.get("config_sha256") != key_config_sha256 or pin.get("key_id") != ctx.get("key_id"):
            return "B-KEY"
        return None


class IdentityHygieneCheck:
    """캡슐 안 식별 위생(부록 9 조건 C3, FR-ENC-10, FR-CRT-03~08). 허용 목록 방식이며 모르는 것은 보내지 않는다."""

    name = "idn"
    ALLOWED_HEADERS = ("content-type", xcert.HEADER)

    def check(self, ctx: dict, key_config_sha256: str | None, policy: dict) -> str | None:
        names = [str(h).lower() for h in ctx.get("headers", [])]
        profile = ctx.get("certificate_profile", xcert.DEFAULT_PROFILE)
        experiments = ctx.get("experiments") if isinstance(ctx.get("experiments"), dict) else {}
        current_ok = profile == "current" and experiments.get("current_certificate") is True and ctx.get("transport") == "ohttp"
        allowed = set(self.ALLOWED_HEADERS) | ({xcert.LEGACY_SALT_HEADER} if current_ok else set())
        if any(n not in allowed for n in names):
            return "B-IDN"  # 식별 헤더(IDENTIFYING_HEADERS)를 포함해 허용 목록 밖은 모두
        cert = ctx.get("certificate")
        if cert is None:
            return None  # 확인서 없는 경로 ②(실험 정책은 path 검사와 core 가 확인)
        if profile == "current":
            return None if current_ok and not schema_errors("internal_certificate", cert) else "B-IDN"
        if profile != xcert.DEFAULT_PROFILE or ctx.get("salt_outside"):
            return "B-IDN"
        ring = ctx.get("boundary_ring")
        if ring is None or xcert.problem(cert, ring) is not None:
            return "B-IDN"
        return None


CHECKS = {"path": PlaintextDowngradeCheck, "key": KeyPinCheck, "idn": IdentityHygieneCheck}


class CompositeGuard:
    def __init__(self, checks: list | None = None) -> None:
        self.checks = checks if checks is not None else [PlaintextDowngradeCheck()]

    @property
    def names(self) -> list[str]:
        return [c.name for c in self.checks]

    def check(self, ctx: dict, key_config_sha256: str | None, policy: dict) -> str | None:
        for c in self.checks:
            code = c.check(ctx, key_config_sha256, policy)
            if code is not None:
                return code
        return None


ALWAYS = ("path", "key", "idn")  # 순서 고정, 늘 켜짐
ALWAYS_FIRST, ALWAYS_LAST = ALWAYS[0], ALWAYS[-1]


def from_env(value: str | None = None) -> CompositeGuard:
    """설정 값을 확인하고 검사 목록을 만든다. path → key → idn 은 설정과 무관하게 늘 들어간다.
    비었거나 모르는 이름이면 ValueError(기동 거부)."""
    raw = value if value is not None else os.environ.get("N2SF_GUARD_CHECKS", ",".join(ALWAYS[:2]))
    names = [n.strip() for n in raw.split(",") if n.strip()]
    if not names:
        raise ValueError("N2SF_GUARD_CHECKS 가 비었다")
    unknown = [n for n in names if n not in CHECKS]
    if unknown:
        raise ValueError(f"알 수 없는 검사: {unknown}")
    return CompositeGuard([CHECKS[n]() for n in ALWAYS])


def without_key(guard: TransportGuard) -> TransportGuard:
    """key 를 뺀 검사(게시값을 받기 전 단계). CompositeGuard 가 아니면 그대로 돌려준다(그 검사가 알아서 판단)."""
    if isinstance(guard, CompositeGuard):
        return CompositeGuard([c for c in guard.checks if getattr(c, "name", None) != "key"])
    return guard


async def guarded_check(guard: TransportGuard, ctx: dict, key_config_sha256: str | None, policy: dict, timeout: float = 1.0) -> str | None:
    """검사 결과. 예외·시간 초과·정의 밖 반환값이면 B-ERR(보내지 않는다)."""
    try:
        code = await asyncio.wait_for(asyncio.to_thread(guard.check, ctx, key_config_sha256, policy), timeout)
    except Exception:
        return "B-ERR"
    if code is None or code in CODES:
        return code
    return "B-ERR"
