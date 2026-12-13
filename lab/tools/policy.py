"""관리 PC 정책 도구: 승인된 초안만 서명·배포한다(결정 4, FR-OPS-03, GOV-POL-01, R2-M4). 정책 서명 키를 가진 관리 PC 에서만 쓴다.

정책 묶음은 초안 → 2인 승인 → 서명 → 배포 순서로만 바뀐다. 초안·차이·승인은 관리망 control(/admin/policy/drafts)이 하고,
이 도구는 control 이 승인 전용 열쇠(POL-APPROVE-01)로 서명한 승인서를 관리 PC 의 승인 공개키(admin/rings/policy_approval.json)로
확인한 뒤에만 정책 서명 키(admin/keys/policy_signing.json)로 묶음에 서명해 운영 중 정책 폴더(N2SF_POLICY_LIVE_DIR, 기본
state/policy_live)에 policy_bundle.json 으로 쓴다. 승인서 확인: 승인 전용 열쇠 서명, 작성자 ≠ 승인자(INV-POL-01), 초안 내용 해시,
판 이름, 유효기간, 한 번만 쓰기(이미 서명에 쓴 초안 번호는 받지 않는다), 승인 목록 근거(GOV-REF-01)가 모두 찼는지.
core·egress·pathmon·control 은 수정 시각을 보고 다시 읽으며, 서명·승인서가 맞지 않으면 이전 판을 그대로 쓴다(NFR-AVL-03).

실험 정책 판도 2인 승인을 거친다(코디네이터 기본값). 시험 스크립트는 시험용 관리자 두 명(작성자 admin-author, 승인자 admin)으로
자동 승인한다: apply 가 초안 만들기(작성자) → 승인(승인자) → 승인서 확인 → 서명을 한 번에 한다. 토큰은 환경 변수
N2SF_TOKEN_ADMIN_AUTHOR·N2SF_TOKEN_ADMIN(scripts/tokens.sh, Keycloak 이면 lab-admin·lab-admin2)이고 없으면 <state>/issuer 의
시험 발급자로 만든다. control 주소는 --control-url 또는 N2SF_CONTROL_URL(기본 http://127.0.0.1:8087). control 에 닿지 않으면
서명하지 않는다(실패 시 닫힘).
자동 승인(apply, 승인까지 하는 pin-proposal·relay-proposal)은 한 사람이 두 관리자 토큰을 모두 쓰므로 시험 조립을 명시한
N2SF_LAB_ONLY=1 일 때만 열고, 조작 기록에 confirm=self_approved_test 로 남긴다(W4 A-H2). pin-proposal 은 노드 콘솔 값(--expect)
없이 핀을 올리지 않는다(처음 본 값을 믿지 않는다).

서명 전 확인(W4 A-H1): 승인서가 맞아도 서명 전에 이 PC 가 직접(control 이 준 차이를 믿지 않고) 바탕 판(승인서의 base_issue 와 같은
번호로 이 PC 가 서명·보관한 판, 없으면 이 PC 의 마지막 판)과 서명할 내용의 차이를 모두 보여 준다. 대화형 콘솔이면 yes 입력을
받고, 아니면 차이를 본 뒤 --yes 로만 넘긴다. 어느 쪽이었는지(interactive·yes_flag·self_approved_test)와 차이 건수·해시를
policy_sign 행에 남긴다.

  python -m lab.tools.policy apply ohttp_required       PC01: 평문 경로를 B-PTH 로 막는 판
  python -m lab.tools.policy apply plain_allowed         C02: 경로 ① 평문 비교 실험 판
  python -m lab.tools.policy apply ohttp_only            경로 ② 실험 판(확인서·처리 증거 끔)
  python -m lab.tools.policy apply current_certificate   FR-CRT-09 O1 실험 판(실험자 요청에 한해 경로 ③ 에 현행 확인서)
  python -m lab.tools.policy apply gpt2                  공개 소형 언어 모델(고정 리비전 해시)을 승인 모델에 더한 판
  python -m lab.tools.policy apply gemma3                Gemma 3 270M-it(고정 리비전 해시, model_id gemma-3-270m-it)를 승인 모델에 더한 판
  python -m lab.tools.policy apply api_key_in_capsule    PC04 실험 판(egress 가 캡슐 안에 기관 API 키 헤더를 넣으려 함 → B-IDN)
  python -m lab.tools.policy apply padding               FR-ENC-08 패딩을 켠 판(BHTTP 요청을 bucket_bytes 배수로)
  python -m lab.tools.policy apply short_heartbeat       단말 heartbeat 시한을 3초로 줄인 판(시한 초과 → B-DEV 시나리오 DV02)
  python -m lab.tools.policy apply ohttp_only gpt2       여러 판을 겹칠 수 있다
  python -m lab.tools.policy apply default               기동 때와 같은 내용의 판을 새 발행 번호로(초안·승인을 거쳐) 서명해 씀
  python -m lab.tools.policy apply default --pin ext-ai:2:<sha256>
                                                         핀을 직접 바꾼 판(관리자 판단). 경로 관제 제안에서 오는 핀 갱신은 pin-proposal
  python -m lab.tools.policy pin-proposal --dest ext-ai --expect ext-ai:2:<sha256>
                                                         PC03 핀 갱신: 경로 관제(pathmon)의 update_pin 제안 → control 초안(작성자) →
                                                         2인 승인(승인자) → 서명. --expect(필수)는 노드 콘솔이 출력한 값과 맞대 본다
  python -m lab.tools.policy relay-proposal [--to relay-b] [--no-approve]
                                                         PC05 릴레이 전환: 경로 관제의 switch_relay 제안 → control 초안(작성자) →
                                                         2인 승인(승인자) → 서명(GOV-POL-03, 자동 전환 없음). 되돌리기는 apply default
  python -m lab.tools.policy propose <판> [--pin ...] [--reason R]
                                                         초안만 control 에 낸다(작성자). 승인은 대시보드에서 다른 관리자가 한다
  python -m lab.tools.policy propose <판> --out FILE     초안 요청 본문만 파일로 쓴다(망 없이, n2sf.ps1 이 control 에 보낸다)
  python -m lab.tools.policy sign <초안 번호> [--yes]    승인된 초안을 control 에서 받아(승인자 토큰) 확인 → 차이 보기·확인 → 서명·배포
  python -m lab.tools.policy sign --draft-file FILE      control 의 초안 상세 응답을 파일로 받아(망 없이) 확인 → 차이 보기·확인 → 서명·배포
  python -m lab.tools.policy show | archive

발행 번호(R2-M4): 묶음마다 단조 증가 번호 issue 를 서명 대상에 넣는다. 새 번호는 관리자 폴더의 마지막 번호
(admin/policy_issue.json), 운영 중 판, 기동 때 판의 번호 가운데 가장 큰 값 + 1 이다. core·egress·pathmon·control 은
받은 번호보다 낮은 판과 파일 삭제(기동 때 판으로 되돌리기)를 롤백으로 보고 받지 않는다. 그래서 'default' 도 파일을
지우지 않고 기동 때와 같은 내용(같은 policy_version)을 새 번호로 서명한다. 승인서의 바탕 발행 번호보다 뒤에 이 PC 에서 다른 판을
서명했으면 그 승인서로는 서명하지 않는다(초안을 다시 만든다, --allow-older-base 로만 넘긴다).

조작 기록(FR-LOG-08): 서명할 때마다 관리자 폴더의 추가 전용 기록(admin/audit/admin_audit.jsonl, 키 admin/keys/audit_hmac.json
ADM-AUDIT-01, backend.common.audit_trail)에 policy_sign 한 행(판, 발행 번호, 묶음 해시, 겹친 판, 초안 번호, 작성자·승인자 참조값)과
핀을 바꿨으면 pin_update 행을 남긴 뒤에만 운영 중 정책 폴더에 쓴다(기록하지 못하면 배포하지 않는다). 초안·승인 조작은 control 의
기록 사슬(CTL-AUDIT-01)에 남는다. 행위자는 --actor 이름의 HMAC 참조값으로만 남긴다.
보존(GOV-POL-02): 서명한 묶음을 admin/policy_archive/<발행 번호>.json 으로, 그 판의 범위표를 scope/<scope_sha256>.yaml 로 둔다.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Callable

import httpx

from backend.common import http as safe_http
from backend.common import relays as relay_rules
from backend.common.audit_trail import KEY_FILE as AUDIT_KEY_FILE
from backend.common.audit_trail import open_trail
from backend.common.canonical import hash_obj, hmac_hex, sha256_hex
from backend.common.policy import PROVENANCE_FIELDS, SCOPE_FILE, draft_content, finalize_source, scope_digest, sign_bundle
from backend.common.policy_draft import DraftError, approved_bundle_body, diff, verify_for_signing, with_pins
from backend.common.policy_live import BUNDLE_FILE
from backend.common.signing import SIG_FIELD
from backend.node.serving.engine import PINS
from lab import config
from lab.store import load_ring, load_signing_key, read_json

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "config" / "policy" / "policy.json"
SUFFIX = {"ohttp_required": "ohttp-req", "plain_allowed": "plain", "ohttp_only": "ohttp-only", "current_certificate": "cur-cert", "gpt2": "gpt2",
          "gemma3": "gemma3", "api_key_in_capsule": "api-key", "padding": "pad", "short_heartbeat": "hb-short"}
MODEL_VARIANTS = ("gpt2", "gemma3")  # 승인 모델에 공개 모델(고정 리비전 해시)을 더하는 판. 판 이름 = engine.PINS 의 이름
PEOPLE = ("registered_by", "approved_by", "approved_in")
DEFAULT_CONTROL_URL = "http://127.0.0.1:8087"
ARCHIVE_DIR = "policy_archive"
AUDIT_FILE = "admin_audit.jsonl"
DEFAULT_ACTOR = "pc-admin"
SELF_APPROVED = "self_approved_test"  # 시험용 자동 2인 승인(한 사람이 두 토큰)으로 서명했다는 조작 기록 표시
CONFIRM_MODES = ("interactive", "yes_flag", SELF_APPROVED)


class PolicyToolError(SystemExit):
    """도구가 서명하지 않고 끝나는 이유(종료 코드 2, 메시지는 표준 오류)."""

    def __init__(self, message: str) -> None:
        super().__init__(message)


def require_lab_only(what: str) -> None:
    """시험용 자동 2인 승인은 시험 조립 명시(N2SF_LAB_ONLY=1)가 있을 때만(W4 A-H2, GOV-POL-01). 없으면 초안도 만들지 않는다."""
    if not config.lab_only():
        raise PolicyToolError(f"{what}: 시험용 자동 2인 승인(작성자·승인자 토큰을 한 사람이 씀)은 {config.LAB_ONLY_ENV}=1 일 때만 연다. "
                              "운영에서는 propose(작성자) → 대시보드에서 다른 관리자가 승인 → sign <초안 번호>")


def build(source: dict, variants: list[str]) -> dict:
    """원본에 판을 겹친 내용. 판으로 더한 승인 모델의 근거는 출처만 적고 사람 칸은 비운다(control 이 채운다)."""
    src = json.loads(json.dumps(source))
    for v in variants:
        if v in ("ohttp_required", "plain_allowed"):
            src["transport"]["mode"] = v
        elif v == "ohttp_only":
            src["experiments"]["ohttp_only"] = True
        elif v in ("current_certificate", "api_key_in_capsule"):
            src["experiments"][v] = True
        elif v == "padding":
            src["transport"]["padding"]["enabled"] = True
        elif v == "short_heartbeat":  # 시한 초과(NFR-AVL-04) 시나리오 DV02: 시한 3초(보고 주기 2초)
            src["terminals"].update(heartbeat_ttl_seconds=3, report_interval_seconds=2)
        elif v in MODEL_VARIANTS:
            pin = PINS[v]
            for d in src["destinations"]:
                if d["dest_id"] == config.EXT_DEST and not any(m["model_id"] == pin.id for m in d["approved_models"]):
                    d["approved_models"].append({"model_id": pin.id, "file_sha256": pin.weights_sha256, "deepprove_commitment": None,
                                                 "provenance": {"source": f"공개 모델 {pin.display}({pin.repo_id}@{pin.revision[:12]}) 고정 리비전 가중치 파일 SHA-256",
                                                                "registered_by": None, "approved_by": None, "approved_in": None}})
        else:
            raise PolicyToolError(f"알 수 없는 판: {v}")
    if variants:
        src["policy_version"] = f"{src['policy_version']}-{'-'.join(SUFFIX[v] for v in variants)}"
        src["description"] = f"실험 정책 판({', '.join(variants)}). 관리 PC 도구(lab/tools/policy.py)가 2인 승인 뒤 서명했다."
    return src


def _each_provenance(content: dict):
    for d in content.get("destinations", []):
        for m in d.get("approved_models", []):
            if isinstance(m.get("provenance"), dict):
                yield m["provenance"]
        for prov in (d.get("node_provenance") or {}).values():
            if isinstance(prov, dict):
                yield prov


def strip_people(content: dict) -> dict:
    """근거의 사람 칸(등록자·승인자·승인 초안)을 비운 사본. control 이 이전 판에서 잇거나 작성자·승인자로 채운다."""
    out = json.loads(json.dumps(content))
    for prov in _each_provenance(out):
        for k in PEOPLE:
            prov[k] = None
    return out


def baseline_source(source: dict, variants: list[str]) -> dict:
    """기준 판(provision 이 기동 때 쓰는 판) 원본: 판을 겹치고 비운 사람 칸을 provision 으로 채운다. 승인서 없이 서명되는 유일한 판."""
    out = build(source, variants)
    for prov in _each_provenance(out):
        for k in PEOPLE:
            if prov.get(k) is None:
                prov[k] = "provision"
    return out


def parse_pin(value: str) -> tuple[str, int, str]:
    """목적지:key_id:sha256 → (목적지, key_id, sha256). 형식이 틀리면 PolicyToolError."""
    parts = value.split(":")
    if len(parts) != 3 or not parts[1].isdigit() or not 0 < int(parts[1]) < 256 or len(parts[2]) != 64 or not all(c in "0123456789abcdef" for c in parts[2]):
        raise PolicyToolError(f"--pin 형식: 목적지:key_id(1~255):sha256(소문자 16진수 64자) ({value!r})")
    return parts[0], int(parts[1]), parts[2]


def set_pins(bundle: dict, pins: list[tuple[str, int, str]]) -> dict:
    """정책 내용의 핀을 바꾼다. 원본에 없는 목적지는 받지 않는다. 판 이름 끝에 -pin<key_id> 를 둔다."""
    try:
        return with_pins(bundle, pins) if pins else bundle
    except DraftError as exc:
        raise PolicyToolError(exc.message) from exc


def proposed_content(state: Path, variants: list[str], source: Path = SOURCE, pins: list[tuple[str, int, str]] | None = None) -> dict:
    """초안 내용: 원본 + 판 + 핀, 자리표시자(키 설정 해시·범위표 해시) 채움, 근거의 사람 칸은 비움."""
    variants = [] if variants == ["default"] else list(variants)
    kc = base64.b64decode(read_json(state / "egress" / "ohttp_key_config.json")["key_config"])
    content = finalize_source(build(read_json(source), variants), {config.EXT_DEST: sha256_hex(kc)}, scope_digest())
    return strip_people(draft_content(set_pins(content, pins or [])))


# control(관리망) -------------------------------------------------------------------


def control_url(value: str | None = None) -> str:
    return (value or os.environ.get("N2SF_CONTROL_URL") or DEFAULT_CONTROL_URL).rstrip("/")


def admin_tokens(state: Path) -> tuple[str, str]:
    """(작성자, 승인자) 토큰. 환경 변수가 없으면 <state>/issuer 의 시험 발급자로 만든다(값은 출력하지 않는다)."""
    author, approver = os.environ.get(config.TOKEN_ENV["admin-author"]), os.environ.get(config.TOKEN_ENV["admin"])
    if author and approver:
        return author, approver
    issuer_dir = state / "issuer"
    if not (issuer_dir / "issuer_key.json").is_file():
        raise PolicyToolError("관리자 토큰이 없다: N2SF_TOKEN_ADMIN_AUTHOR·N2SF_TOKEN_ADMIN 을 넣거나 시험 발급자 폴더(<state>/issuer)를 둔다")
    from lab.tools import issuer
    from lab.tools.token import mint_kind

    private = issuer.load_private(issuer_dir)
    return author or mint_kind(private, "admin-author", ttl=600), approver or mint_kind(private, "admin", ttl=600)


class ControlClient:
    """control 관리 API(/admin/policy/*) 호출. 공용 안전장치(backend.common.http)만 쓴다. client 는 시험이 넣는 httpx.Client(TestClient)."""

    def __init__(self, url: str, author_token: str | None, approver_token: str | None, timeout: float = 15.0,
                 client: httpx.Client | None = None) -> None:
        self.url = url
        self.author = author_token
        self.approver = approver_token
        self.timeout = timeout
        self.client = client

    def _send(self, method: str, path: str, token: str, body: dict | None) -> safe_http.BoundedResponse:
        kw = {"headers": {"authorization": f"Bearer {token}"}}
        if body is not None:
            kw["json"] = body
        if self.client is not None:
            return safe_http.request(self.client, method, self.url + path, **kw)
        with httpx.Client(timeout=self.timeout, trust_env=False) as client:
            return safe_http.request(client, method, self.url + path, **kw)

    def _call(self, method: str, path: str, token: str | None, body: dict | None = None) -> dict:
        if not token:
            raise PolicyToolError("관리자 토큰이 없다")
        try:
            r = self._send(method, path, token, body)
        except (httpx.HTTPError, safe_http.UnsafeResponse) as exc:
            raise PolicyToolError(f"control({self.url})에 닿지 않아 서명하지 않는다: {type(exc).__name__}") from exc
        try:
            data = r.json()
        except ValueError:
            data = None
        if r.status_code >= 400 or not isinstance(data, dict):
            err = (data or {}).get("error") if isinstance(data, dict) else None
            detail = f"{err.get('code')}: {err.get('message') or err.get('reason')}" if isinstance(err, dict) else str(err or r.status_code)
            raise PolicyToolError(f"control {method} {path} 거부(HTTP {r.status_code}, {detail})")
        return data

    def create_draft(self, proposed: dict, reason: str, origin: str = "tool") -> dict:
        return self._call("POST", "/admin/policy/drafts", self.author, {"proposed": proposed, "reason": reason, "origin": origin})["draft"]

    def create_from_proposal(self, proposal_id: int, reason: str = "") -> dict:
        return self._call("POST", "/admin/policy/drafts", self.author, {"from_proposal": proposal_id, "reason": reason})["draft"]

    def approve(self, draft_id: str) -> dict:
        return self._call("POST", f"/admin/policy/drafts/{draft_id}/approve", self.approver)["draft"]

    def detail(self, draft_id: str) -> dict:
        return self._call("GET", f"/admin/policy/drafts/{draft_id}", self.approver or self.author)

    def proposals(self) -> list[dict]:
        return list(self._call("GET", "/admin/pathmon/actions", self.approver or self.author).get("proposals") or [])


# 서명 ---------------------------------------------------------------------------


def _issue_of(path: Path) -> int:
    try:
        return int(read_json(path)["issue"])
    except (OSError, ValueError, KeyError, TypeError):
        return 0


def next_issue(state: Path, live: Path) -> int:
    """관리자 폴더의 마지막 번호, 운영 중 판, 기동 때 판 가운데 가장 큰 번호 + 1."""
    return 1 + max(_issue_of(state / "admin" / config.POLICY_ISSUE_FILE), _issue_of(live / BUNDLE_FILE),
                   _issue_of(state / "core" / "policy" / "policy_bundle.json"))


def _trail(state: Path):
    key_file = state / "admin" / "keys" / AUDIT_KEY_FILE
    if not key_file.exists():
        raise PolicyToolError(f"조작 기록 키가 없다({key_file}). 옛 상태 폴더면 다시 프로비저닝한다")
    return open_trail(state / "admin" / "audit" / AUDIT_FILE, key_file)


def used_drafts(state: Path) -> set[str]:
    """이미 서명에 쓴 초안 번호(관리 PC 조작 기록의 policy_sign 행). 같은 승인서로 두 번 서명하지 않는다."""
    return {str(r["draft_id"]) for r in _trail(state).rows(kinds=("policy_sign",)) if r.get("draft_id")}


def record_sign(state: Path, bundle: dict, variants: list[str], pins: list[tuple[str, int, str]], actor: str = DEFAULT_ACTOR,
                approval: dict | None = None, review: dict | None = None) -> dict:
    """정책 서명·핀 갱신을 관리자 폴더의 추가 전용 기록에 남긴다. 기록하지 못하면 예외(배포하지 않는다).
    review: 서명 전 확인(confirm 방식, 이 PC 가 계산한 차이 건수·해시, 바탕 발행 번호)."""
    trail = _trail(state)
    actor_ref = hmac_hex(trail.writer.key, b"actor:" + actor.encode("utf-8"))[:16]
    approval = approval or {}
    row = trail.append("policy_sign", actor_ref=actor_ref, policy_version=bundle["policy_version"], issue=bundle["issue"],
                       bundle_hash=hash_obj(bundle), variants=list(variants), signer_key_id=(bundle.get(SIG_FIELD) or {}).get("key_id"),
                       draft_id=approval.get("draft_id"), draft_hash=approval.get("draft_hash"), author_ref=approval.get("author_ref"),
                       approver_ref=approval.get("approver_ref"), approval_key_id=(approval.get("sig") or {}).get("key_id"),
                       **(review or {}))
    for dest_id, key_id, sha in pins:
        trail.append("pin_update", actor_ref=actor_ref, policy_version=bundle["policy_version"], dest_id=dest_id, key_id=key_id,
                     config_sha256=sha, issue=bundle["issue"], draft_id=approval.get("draft_id"))
    return row


def archive_bundle(state: Path, bundle: dict) -> Path:
    """서명한 묶음과 그 판의 범위표를 관리 PC 보관소에 둔다(GOV-POL-02). 같은 번호가 있으면 그대로 둔다."""
    folder = state / "admin" / ARCHIVE_DIR
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{int(bundle['issue']):06d}.json"
    if not path.exists():
        path.write_text(json.dumps(bundle, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    sha = bundle.get("scope_sha256")
    if isinstance(sha, str) and len(sha) == 64:
        target = folder / "scope" / f"{sha}.yaml"
        if not target.exists() and scope_digest(SCOPE_FILE) == sha:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SCOPE_FILE, target)
    return path


def _write_live(state: Path, live: Path, bundle: dict) -> None:
    target = live / BUNDLE_FILE
    live.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(json.dumps(bundle, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
    os.replace(tmp, target)
    counter = state / "admin" / config.POLICY_ISSUE_FILE
    counter.write_text(json.dumps({"issue": bundle["issue"]}), encoding="utf-8", newline="\n")


def base_bundle(state: Path, live: Path, base_issue: int | None = None) -> dict | None:
    """차이의 바탕: 이 PC 가 가진 판(보관소·운영 중 판·기동 때 판) 가운데 발행 번호가 base_issue 인 것, 없으면 가장 높은 번호.
    control 이 준 차이(changes)나 바탕 판을 믿지 않으려고 이 PC 의 사본만 본다(W4 A-H1)."""
    folder = state / "admin" / ARCHIVE_DIR
    paths = [*(sorted(folder.glob("*.json")) if folder.is_dir() else []), live / BUNDLE_FILE, state / "core" / "policy" / "policy_bundle.json"]
    found: list[dict] = []
    for path in paths:
        try:
            doc = read_json(path)
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict) and isinstance(doc.get("issue"), int):
            found.append(doc)
    same = [d for d in found if d["issue"] == base_issue]
    return (same or sorted(found, key=lambda d: d["issue"]) or [None])[-1]


def local_changes(state: Path, live: Path, proposed: dict, base_issue: int | None = None) -> tuple[list[dict], int | None]:
    """이 PC 가 계산한 바탕 판 → 서명할 내용의 변경점 전부와 바탕 발행 번호."""
    base = base_bundle(state, live, base_issue)
    return diff(draft_content(base) if base else None, proposed), (base or {}).get("issue")


def show_changes(changes: list[dict], base_issue: int | None, out: Callable[[str], None] = print) -> None:
    """변경점을 모두 보인다(앞 몇 건으로 자르지 않는다). 값은 policy_draft 가 줄인 JSON 문자열이다(묶음에 원문·열쇠는 없다)."""
    out(f"서명할 내용의 차이(이 PC 가 계산, 바탕 발행 번호 {base_issue if base_issue is not None else '없음'}): {len(changes)}건")
    for c in changes:
        mark = {"added": "+", "removed": "-"}.get(c["change"], "~")
        out(f"  {mark} {c['path']}: {c['before'] if c['before'] is not None else '-'} → {c['after'] if c['after'] is not None else '-'}")


def confirm_sign(changes: list[dict], confirm: str | None, ask: Callable[[str], str] | None = None) -> str:
    """서명 전 사람 확인. confirm 을 주면(--yes 등) 그 방식으로 기록하고, 없으면 대화형 콘솔에서 yes 를 받는다.
    콘솔이 아니고 confirm 도 없으면 서명하지 않는다(실패 시 닫힘). 시험 자동 승인 표시는 시험 조립에서만 받는다."""
    if confirm is not None:
        if confirm not in CONFIRM_MODES:
            raise PolicyToolError(f"알 수 없는 확인 방식: {confirm}")
        if confirm == SELF_APPROVED:
            require_lab_only("자동 승인 서명")
        return confirm
    missing = ("서명 전 확인이 없다: 대화형 콘솔에서 차이를 보고 yes 를 입력하거나, 차이를 본 뒤 --yes 로 서명한다"
               "(건너뛴 사실은 조작 기록에 남는다)")
    if ask is None:
        if not sys.stdin or not sys.stdin.isatty():
            raise PolicyToolError(missing)
        ask = input
    try:
        answer = ask(f"위 {len(changes)}건을 서명·배포하려면 yes 를 입력한다: ")
    except (EOFError, OSError) as exc:  # Windows 의 NUL 은 콘솔로 보이지만 읽으면 바로 끝이다
        raise PolicyToolError(missing) from exc
    if answer.strip().lower() != "yes":
        raise PolicyToolError("서명하지 않았다(확인 입력이 yes 가 아니다)")
    return "interactive"


def sign_approved(state: Path, live: Path, detail: dict, *, actor: str = DEFAULT_ACTOR, variants: list[str] | None = None,
                  pins: list[tuple[str, int, str]] | None = None, allow_older_base: bool = False, confirm: str | None = None,
                  ask: Callable[[str], str] | None = None, out: Callable[[str], None] = print) -> dict:
    """control 의 초안 상세({"draft", "proposed", "approval"})를 확인하고, 이 PC 가 계산한 차이를 보여 확인받은 뒤 서명해
    운영 중 정책 폴더에 쓴다. confirm: yes_flag(--yes)·self_approved_test(시험 자동 승인)·interactive, None 이면 콘솔에서 묻는다."""
    approval, proposed = detail.get("approval"), detail.get("proposed")
    if not isinstance(approval, dict) or not isinstance(proposed, dict):
        raise PolicyToolError("승인되지 않은 초안이다(2인 승인 뒤에만 서명한다)")
    ring_file = state / "admin" / "rings" / config.APPROVAL_RING_FILE
    if not ring_file.is_file():
        raise PolicyToolError(f"승인서 검증 공개키가 없다({ring_file}). 다시 프로비저닝한다")
    try:
        verify_for_signing(approval, proposed, load_ring(ring_file), used=used_drafts(state))
    except DraftError as exc:
        raise PolicyToolError(f"승인서 확인 실패({exc.code}): {exc.message}") from exc
    last = _issue_of(state / "admin" / config.POLICY_ISSUE_FILE)
    if approval["base_issue"] < last and not allow_older_base:
        raise PolicyToolError(f"초안 {approval['draft_id']} 의 바탕 판(발행 번호 {approval['base_issue']}) 뒤에 이 PC 에서 다른 판(발행 번호 {last})을 "
                              "서명했다. 그 판을 적재한 뒤 초안을 다시 만든다(배포하지 않은 판이면 --allow-older-base)")
    changes, seen = local_changes(state, live, proposed, approval["base_issue"])
    show_changes(changes, seen, out)
    mode = confirm_sign(changes, confirm, ask)
    review = {"confirm": mode, "diff_total": len(changes), "diff_hash": hash_obj(changes), "diff_base_issue": seen}
    issue = next_issue(state, live)
    bundle = sign_bundle(load_signing_key(state / "admin" / "keys" / "policy_signing.json"), approved_bundle_body(proposed, approval, issue))
    record_sign(state, bundle, list(variants or []), list(pins or []), actor, approval, review)  # 기록하지 못하면 예외로 끝나 배포하지 않는다
    archive_bundle(state, bundle)
    _write_live(state, live, bundle)
    return bundle


def _same_content(a: dict, b: dict) -> bool:
    return hash_obj(strip_people(a)) == hash_obj(strip_people(b))


def apply(state: Path, live: Path, variants: list[str], source: Path = SOURCE, pins: list[tuple[str, int, str]] | None = None,
          actor: str = DEFAULT_ACTOR, *, url: str | None = None, reason: str | None = None, client: ControlClient | None = None) -> dict:
    """시험용 자동 2인 승인: 초안(작성자) → 승인(승인자) → 승인서 확인 → 서명. control 이 내용을 근거 칸 말고 바꿨으면 서명하지 않는다.
    시험 조립(N2SF_LAB_ONLY=1)에서만 연다."""
    require_lab_only("apply")
    variants = [] if variants == ["default"] else list(variants)
    proposed = proposed_content(state, variants, source, pins)
    client = client or ControlClient(control_url(url), *admin_tokens(state))
    label = ", ".join(variants) or "default"
    draft = client.create_draft(proposed, reason or f"관리 PC 도구 판: {label}" + (f", 핀 {len(pins)}개" if pins else ""))
    client.approve(draft["draft_id"])
    detail = client.detail(draft["draft_id"])
    if not _same_content(detail.get("proposed") or {}, proposed):
        raise PolicyToolError("control 이 돌려준 승인 내용이 낸 초안과 다르다(서명하지 않는다)")
    return sign_approved(state, live, detail, actor=actor, variants=variants, pins=pins, confirm=SELF_APPROVED)


def pin_from_proposal(state: Path, live: Path, dest_id: str, *, expect: tuple[str, int, str] | None = None, url: str | None = None,
                      actor: str = DEFAULT_ACTOR, approve: bool = True, client: ControlClient | None = None) -> dict:
    """PC03 핀 갱신: 경로 관제 update_pin 제안 → control 초안(작성자) → 2인 승인(승인자) → 서명. approve=False 면 초안만.
    노드 콘솔이 출력한 값(expect)과 같은 제안만 쓴다(경로 관제가 처음 본 값을 그대로 믿지 않는다). 승인까지는 시험 조립에서만."""
    if expect is None or expect[0] != dest_id:
        raise PolicyToolError("pin-proposal 은 노드 콘솔이 출력한 목적지:key_id:sha256(--expect) 없이 핀을 올리지 않는다")
    if approve:
        require_lab_only("pin-proposal")
    client = client or ControlClient(control_url(url), *admin_tokens(state))
    props = [p for p in client.proposals() if p.get("kind") == "update_pin" and p.get("dest_id") == dest_id and not p.get("applied")]
    props = [p for p in props if (p.get("detail") or {}).get("key_id") == expect[1] and (p.get("detail") or {}).get("config_sha256") == expect[2]]
    if not props:
        raise PolicyToolError(f"{dest_id} 의 핀 갱신 제안(update_pin)이 경로 관제에 없다")
    prop = max(props, key=lambda p: p["proposal_id"])
    draft = client.create_from_proposal(int(prop["proposal_id"]), f"경로 관제 핀 갱신 제안 #{prop['proposal_id']}")
    if not approve:
        return {"draft": draft}
    client.approve(draft["draft_id"])
    detail = client.detail(draft["draft_id"])
    pins = [p for p in detail["proposed"]["transport"]["key_pins"] if p["dest_id"] == dest_id]
    detail_pin = (dest_id, prop["detail"]["key_id"], prop["detail"]["config_sha256"])
    if len(pins) != 1 or (pins[0]["key_id"], pins[0]["config_sha256"]) != detail_pin[1:]:
        raise PolicyToolError("승인된 초안의 핀이 경로 관제 제안 값과 다르다(서명하지 않는다)")
    return sign_approved(state, live, detail, actor=actor, variants=[], pins=[detail_pin], confirm=SELF_APPROVED)


def relay_from_proposal(state: Path, live: Path, to_relay: str | None = None, *, url: str | None = None, actor: str = DEFAULT_ACTOR,
                        approve: bool = True, client: ControlClient | None = None) -> dict:
    """PC05 릴레이 전환: 경로 관제 switch_relay 제안 → control 초안(작성자) → 2인 승인(승인자) → 서명. approve=False 면 초안만.
    승인된 초안의 주 릴레이가 제안의 전환 대상과 다르면 서명하지 않는다. 승인까지는 시험 조립에서만."""
    if approve:
        require_lab_only("relay-proposal")
    client = client or ControlClient(control_url(url), *admin_tokens(state))
    props = [p for p in client.proposals() if p.get("kind") == "switch_relay" and not p.get("applied")
             and (to_relay is None or (p.get("detail") or {}).get("to_relay") == to_relay)]
    if not props:
        raise PolicyToolError("릴레이 전환 제안(switch_relay)이 경로 관제에 없다(PC05 가 발화했는지 경로 관제 화면에서 본다)")
    prop = max(props, key=lambda p: p["proposal_id"])
    target = prop["detail"]["to_relay"]
    draft = client.create_from_proposal(int(prop["proposal_id"]), f"경로 관제 릴레이 전환 제안 #{prop['proposal_id']}")
    if not approve:
        return {"draft": draft}
    client.approve(draft["draft_id"])
    detail = client.detail(draft["draft_id"])
    main = relay_rules.primary(detail["proposed"]["transport"])
    if main is None or main.relay_id != target:
        raise PolicyToolError("승인된 초안의 주 릴레이가 경로 관제 제안과 다르다(서명하지 않는다)")
    return sign_approved(state, live, detail, actor=actor, variants=[f"relay:{target}"], confirm=SELF_APPROVED)


def _summary(b: dict) -> str:
    draft = (b.get("approval") or {}).get("draft_id") or "-"
    main = relay_rules.primary(b["transport"])
    return (f"{b['policy_version']} 발행 번호 {b['issue']} 초안 {draft} (transport.mode={b['transport']['mode']}, "
            f"relay={main.relay_id if main else '-'}, "
            f"ohttp_only={b['experiments']['ohttp_only']}, current_certificate={b['experiments']['current_certificate']})")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=["apply", "propose", "sign", "pin-proposal", "relay-proposal", "show", "archive"])
    ap.add_argument("args", nargs="*", help="apply·propose: 판 이름들, sign: 초안 번호")
    ap.add_argument("--state", default="state")
    ap.add_argument("--live", default=config.POLICY_LIVE_DIR or "state/policy_live")
    ap.add_argument("--control-url", default=None, help=f"관리망 control 주소(기본 N2SF_CONTROL_URL 또는 {DEFAULT_CONTROL_URL})")
    ap.add_argument("--pin", action="append", default=[], help="목적지:key_id:sha256 (관리자 판단 핀 갱신)")
    ap.add_argument("--reason", default=None)
    ap.add_argument("--out", default=None, help="propose: 초안 요청 본문을 이 파일로만 쓴다(망 없이)")
    ap.add_argument("--draft-file", default=None, help="sign: control 의 초안 상세 응답 파일(망 없이)")
    ap.add_argument("--dest", default=config.EXT_DEST, help="pin-proposal: 목적지")
    ap.add_argument("--expect", default=None, help="pin-proposal: 노드 콘솔이 출력한 목적지:key_id:sha256 과 맞대 본다")
    ap.add_argument("--no-approve", action="store_true", help="pin-proposal·relay-proposal: 초안만 만든다(승인은 대시보드에서)")
    ap.add_argument("--to", default=None, help="relay-proposal: 전환 대상 릴레이(예: relay-b). 비우면 가장 최근 제안")
    ap.add_argument("--allow-older-base", action="store_true")
    ap.add_argument("--yes", action="store_true", help="sign: 차이를 본 뒤 대화형 확인 없이 서명(조작 기록에 confirm=yes_flag 로 남는다)")
    ap.add_argument("--actor", default=DEFAULT_ACTOR, help="조작 기록의 행위자 이름(HMAC 참조값으로만 남긴다)")
    a = ap.parse_args()
    state, live = Path(a.state), Path(a.live)
    if a.cmd == "show":
        target = live / BUNDLE_FILE
        if not target.exists():
            print("운영 중 판 없음(기동 때 판 사용)")
            return
        print(_summary(read_json(target)))
        return
    if a.cmd == "archive":
        folder = state / "admin" / ARCHIVE_DIR
        for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
            b = read_json(path)
            scope = "있음" if (folder / "scope" / f"{b.get('scope_sha256')}.yaml").is_file() else "없음"
            print(f"{_summary(b)} 범위표 보존 {scope}")
        return
    pins = [parse_pin(v) for v in a.pin]
    if a.cmd == "apply":
        print("적용: " + _summary(apply(state, live, a.args, pins=pins, actor=a.actor, url=a.control_url, reason=a.reason)))
    elif a.cmd == "propose":
        variants = [] if a.args == ["default"] else list(a.args)
        proposed = proposed_content(state, variants, pins=pins)
        reason = a.reason or f"관리 PC 도구 판: {', '.join(variants) or 'default'}"
        if a.out:
            out = Path(a.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps({"proposed": proposed, "reason": reason, "origin": "tool"}, ensure_ascii=False), encoding="utf-8", newline="\n")
            print(f"초안 요청: {proposed['policy_version']} → {out}")
            return
        client = ControlClient(control_url(a.control_url), admin_tokens(state)[0], None)
        draft = client.create_draft(proposed, reason)
        print(f"초안 {draft['draft_id']}: {draft['policy_version']} 변경 {draft['changes_total']}건(승인 대기, 다른 관리자가 승인한다)")
    elif a.cmd == "sign":
        if a.draft_file:
            detail = json.loads(Path(a.draft_file).read_text(encoding="utf-8-sig"))
        elif len(a.args) == 1:
            client = ControlClient(control_url(a.control_url), None, admin_tokens(state)[1])
            detail = client.detail(a.args[0])
        else:
            ap.error("sign 은 초안 번호 하나 또는 --draft-file 이 필요하다")
        print("서명: " + _summary(sign_approved(state, live, detail, actor=a.actor, allow_older_base=a.allow_older_base,
                                                  confirm="yes_flag" if a.yes else None)))
    elif a.cmd == "pin-proposal":
        expect = parse_pin(a.expect) if a.expect else None
        out = pin_from_proposal(state, live, a.dest, expect=expect, url=a.control_url, actor=a.actor, approve=not a.no_approve)
        if "draft" in out:
            print(f"초안 {out['draft']['draft_id']}: {out['draft']['policy_version']}(승인 대기)")
        else:
            print("핀 갱신: " + _summary(out))
    elif a.cmd == "relay-proposal":
        out = relay_from_proposal(state, live, a.to, url=a.control_url, actor=a.actor, approve=not a.no_approve)
        if "draft" in out:
            print(f"초안 {out['draft']['draft_id']}: {out['draft']['policy_version']}(승인 대기)")
        else:
            print("릴레이 전환: " + _summary(out))


if __name__ == "__main__":
    main()
