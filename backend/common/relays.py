"""릴레이 A·B 공용 규칙(FR-LAB-08, FR-PTH-08, IF-NET-05, GOV-POL-03, 분석서 4.6.5 relays).

정책 묶음 transport.relays 는 relay-a(운영 주체 relay-co-a, primary)와 relay-b(relay-co-b, backup) 두 개다(분석서 제약 ⑩:
RelaySelector 는 주·예비 두 개만). egress 는 서명된 정책의 주(primary) 릴레이로만 보낸다. 예비로 바꾸는 것은 여는 방향이라
경로 관제(pathmon)가 전환 제안(switch_relay)만 만들고, control 초안 → 2인 승인 → 관리 PC 서명을 거친 새 판으로만 바뀐다
(자동 전환 없음, INV-POL-02). 이 모듈은 egress·pathmon·control·관리 PC 도구가 같은 규칙을 쓰게 모은 것이다.

  별칭       예전 단일 릴레이 이름 relay-lab-1 은 relay-a 와 같다(묶음 판 4~7, 시험 관측 기록, 텔레메트리, 화면 자료).
             비교·집계는 늘 canonical() 을 거친다. 서명하는 새 판(8)에는 새 이름만 쓴다.
  역할       primary | backup. 판 4~7 의 ohttp_relay 는 primary 로 읽는다(그 판에는 릴레이가 하나뿐이었다).
  전환 대상  예비 가운데 운영 주체 라벨이 주 릴레이와 다르고 AI 쪽(OHTTP 목적지) 운영 주체와도 다른 것만(IF-NET-05, 조건 C1).
  임계값     PC05(릴레이 이상)·PC07(증거 위반 비율)의 임계는 서명 정책 risk_thresholds 칸이다(코디네이터 기본값: 문서에 수치가
             없어 시작값을 정해 두었다). 판 4~7 묶음은 DEFAULT_THRESHOLDS 를 쓴다.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

LEGACY_ALIASES = {"relay-lab-1": "relay-a"}  # 예전 이름 → 지금 이름(같은 릴레이)
ROLES = ("primary", "backup")
LEGACY_ROLE = "ohttp_relay"  # 판 4~7: 단일 릴레이(주로 읽는다)
SWITCH_SUFFIX = "-relay-"  # 전환 판 이름 끝(…-relay-b)
POLICY_VERSION_MAX = 62

# 시작값(문서에 수치 없음, 코디네이터 기본값). egress 지연은 릴레이 + 노드 왕복이라 노드가 느려도 오른다(한계).
DEFAULT_THRESHOLDS = {
    "pc05": {"window_seconds": 60, "min_samples": 3, "error_rate": 0.5, "p95_ms": 20000, "unencapsulated_burst": 5},
    "pc07": {"window_seconds": 600, "min_samples": 5, "ratio": 0.2},
}
PC07_CODES = ("D-EVI", "D-RPL")


class RelayError(ValueError):
    """릴레이 목록 형식·전환 규칙 위반."""


def canonical(relay_id: object) -> str | None:
    if not isinstance(relay_id, str) or not relay_id:
        return None
    return LEGACY_ALIASES.get(relay_id, relay_id)


@dataclass(frozen=True)
class Relay:
    relay_id: str
    operator: str
    role: str  # primary | backup

    def to_dict(self) -> dict:
        return {"relay_id": self.relay_id, "operator": self.operator, "role": self.role}


def relays_of(transport: dict | None) -> list[Relay]:
    """정책 transport.relays 를 정규화(별칭, 예전 역할)한 목록. 형식이 틀린 항목은 버린다."""
    out: list[Relay] = []
    for r in (transport or {}).get("relays", []) or []:
        if not isinstance(r, dict):
            continue
        rid = canonical(r.get("relay_id"))
        if rid is None:
            continue
        role = r.get("role")
        role = "primary" if role == LEGACY_ROLE else role
        out.append(Relay(rid, str(r.get("operator") or ""), role if role in ROLES else "backup"))
    return out


def primary(transport: dict | None) -> Relay | None:
    """주 릴레이. 주가 정확히 하나가 아니면 None(egress 는 보내지 않는다, 닫힘)."""
    rows = [r for r in relays_of(transport) if r.role == "primary"]
    return rows[0] if len(rows) == 1 else None


def ai_operators(destinations: list[dict] | None) -> dict[str, str]:
    """OHTTP 로 가는 목적지(기관 밖 AI)의 운영 주체 라벨. {dest_id: operator}."""
    return {d["dest_id"]: str(d.get("operator") or "") for d in destinations or []
            if isinstance(d, dict) and d.get("route", "ohttp") == "ohttp" and d.get("dest_id")}


def switch_targets(transport: dict | None, destinations: list[dict] | None, current: str | None = None) -> list[Relay]:
    """전환할 수 있는 예비 릴레이(IF-NET-05): 지금 주 릴레이와 운영 주체가 다르고, AI 쪽 운영 주체와도 다른 것."""
    rows = relays_of(transport)
    main = primary(transport)
    cur = canonical(current) if current else (main.relay_id if main else None)
    cur_row = next((r for r in rows if r.relay_id == cur), None)
    ai = set(ai_operators(destinations).values())
    out = []
    for r in rows:
        if r.relay_id == cur or r.role != "backup":
            continue
        if cur_row is not None and r.operator == cur_row.operator:
            continue
        if r.operator in ai:
            continue
        out.append(r)
    return out


def validate_relays(transport: dict) -> None:
    """서명하는 판(8)의 릴레이 목록: relay_id 겹침 없음, 예전 이름·예전 역할 없음, 주 하나, 예비 하나 이하(주·예비 두 개만)."""
    raw = transport.get("relays") or []
    ids = [r.get("relay_id") for r in raw if isinstance(r, dict)]
    if len(ids) != len(raw) or len(set(ids)) != len(ids):
        raise RelayError("릴레이 relay_id 가 겹치거나 형식이 틀렸다")
    if any(i in LEGACY_ALIASES for i in ids):
        raise RelayError("새 판에는 예전 릴레이 이름(relay-lab-1)을 쓰지 않는다(relay-a)")
    roles = [r.get("role") for r in raw]
    if any(role not in ROLES for role in roles):
        raise RelayError("릴레이 역할은 primary 또는 backup 이다")
    if roles.count("primary") != 1 or roles.count("backup") > 1:
        raise RelayError("주 릴레이 하나와 예비 릴레이 하나 이하(분석서 제약 ⑩)")
    if any(not str(r.get("operator") or "").strip() for r in raw):
        raise RelayError("릴레이 운영 주체 라벨이 비었다(IF-NET-05)")


def thresholds(doc: dict | None) -> dict:
    """정책 risk_thresholds 칸(없으면 시작값). 모르는 칸은 버리고 빠진 칸은 시작값으로."""
    src = doc if isinstance(doc, dict) else {}
    out = {}
    for rule, defaults in DEFAULT_THRESHOLDS.items():
        given = src.get(rule) if isinstance(src.get(rule), dict) else {}
        out[rule] = {k: given.get(k, v) for k, v in defaults.items()}
    return out


def with_primary(proposed: dict, to_relay: str) -> dict:
    """주 릴레이를 to_relay 로 바꾼 새 초안 내용(나머지는 예비). 판 이름 끝에 -relay-<b> 를 붙인다(있으면 바꾼다).
    전환 대상 규칙(IF-NET-05)을 어기면 RelayError."""
    out = json.loads(json.dumps(proposed))
    to = canonical(to_relay)
    transport = out["transport"]
    targets = {r.relay_id for r in switch_targets(transport, out.get("destinations"))}
    if to not in targets:
        raise RelayError(f"{to_relay} 은 전환 대상이 아니다(예비 릴레이이고 운영 주체가 주 릴레이·AI 쪽과 달라야 한다, IF-NET-05)")
    for r in transport["relays"]:
        r["relay_id"] = canonical(r["relay_id"])
        r["role"] = "primary" if r["relay_id"] == to else "backup"
    version = out["policy_version"]
    stem, sep, tail = version.rpartition(SWITCH_SUFFIX)
    version = stem if sep and tail and "-" not in tail else version
    out["policy_version"] = f"{version}{SWITCH_SUFFIX}{to.rsplit('-', 1)[-1]}"
    if len(out["policy_version"]) > POLICY_VERSION_MAX:
        raise RelayError("policy_version 이 너무 길다")
    return out


def relay_urls(raw: str, fallback: str) -> dict[str, str]:
    """N2SF_RELAY_URLS("relay-a=http://relay:8082,relay-b=http://relay_b:8082")를 읽는다. 비었으면 {"": fallback}(예전 단일 릴레이
    구성: 정책의 주 릴레이가 무엇이든 N2SF_RELAY_URL 로 보낸다). 형식이 틀리면 RelayError(기동 거부)."""
    if not raw.strip():
        return {"": fallback}
    out: dict[str, str] = {}
    for part in raw.split(","):
        name, sep, url = part.strip().partition("=")
        rid = canonical(name.strip())
        if not sep or rid is None or not url.strip().startswith(("http://", "https://")):
            raise RelayError(f"N2SF_RELAY_URLS 형식: 이름=주소[,이름=주소] ({part.strip()!r})")
        out[rid] = url.strip().rstrip("/")
    return out


def url_for(urls: dict[str, str], relay_id: str | None) -> str | None:
    """정책이 고른 릴레이의 주소. 예전 단일 구성이면 늘 그 주소, 아니면 목록에 있어야 한다(없으면 None, 보내지 않는다)."""
    if "" in urls:
        return urls[""]
    return urls.get(canonical(relay_id) or "")
