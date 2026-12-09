"""실험 정책 판 적용 도구(FR-ENC-03·10, PC01, 경로 비교). 정책 서명 키를 가진 관리자 PC(또는 관리 VM)에서만 쓴다.

config/policy/policy.json 원본에서 판을 만들고 정책 서명 키(state/admin)로 서명해 운영 중 정책 폴더
(N2SF_POLICY_LIVE_DIR, 기본 state/policy_live)에 policy_bundle.json 으로 쓴다. core·egress·pathmon·control 은
수정 시각을 보고 다시 읽으며, 서명이 맞지 않으면 이전 판을 그대로 쓴다. 판마다 policy_version 이 달라 판정 기록에 남는다.

  python -m lab.tools.policy apply ohttp_required        PC01: 평문 경로를 B-PTH 로 막는 판
  python -m lab.tools.policy apply plain_allowed         C02: 경로 ① 평문 비교 실험 판
  python -m lab.tools.policy apply ohttp_only            경로 ② 실험 판(확인서·처리 증거 끔)
  python -m lab.tools.policy apply current_certificate   FR-CRT-09 O1 실험 판(실험자 요청에 한해 경로 ③ 에 현행 확인서)
  python -m lab.tools.policy apply gpt2                  공개 소형 언어 모델(고정 리비전 해시)을 승인 모델에 더한 판
  python -m lab.tools.policy apply gemma3                Gemma 3 270M-it(고정 리비전 해시, model_id gemma-3-270m-it)를 승인 모델에 더한 판
  python -m lab.tools.policy apply api_key_in_capsule    PC04 실험 판(egress 가 캡슐 안에 기관 API 키 헤더를 넣으려 함 → B-IDN)
  python -m lab.tools.policy apply padding               FR-ENC-08 패딩을 켠 판(BHTTP 요청을 bucket_bytes 배수로)
  python -m lab.tools.policy apply ohttp_only gpt2       여러 판을 겹칠 수 있다
  python -m lab.tools.policy apply default               기동 때와 같은 내용의 판을 새 발행 번호로 서명해 씀
  python -m lab.tools.policy apply default --pin ext-ai:2:<sha256>
                                                         PC03 핀 갱신: 목적지 키 핀을 노드가 새로 게시한 키 설정(key_id·SHA-256)으로.
                                                         값은 노드 콘솔(lab.tools.ctl node keys show|rotate)이 출력한다. 여러 번 줄 수 있다
  python -m lab.tools.policy show

발행 번호(R2-M4): 묶음마다 단조 증가 번호 issue 를 서명 대상에 넣는다. 새 번호는 관리자 폴더의 마지막 번호
(admin/policy_issue.json), 운영 중 판, 기동 때 판의 번호 가운데 가장 큰 값 + 1 이다. core·egress·pathmon·control 은
받은 번호보다 낮은 판과 파일 삭제(기동 때 판으로 되돌리기)를 롤백으로 보고 받지 않는다. 그래서 'default' 도 파일을
지우지 않고 기동 때와 같은 내용(같은 policy_version)을 새 번호로 서명한다.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path

from backend.common.canonical import sha256_hex
from backend.common.policy import finalize_source, sign_bundle
from backend.common.policy_live import BUNDLE_FILE
from backend.node.serving.engine import PINS
from lab import config
from lab.store import load_signing_key, read_json

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "config" / "policy" / "policy.json"
SUFFIX = {"ohttp_required": "ohttp-req", "plain_allowed": "plain", "ohttp_only": "ohttp-only", "current_certificate": "cur-cert", "gpt2": "gpt2",
          "gemma3": "gemma3", "api_key_in_capsule": "api-key", "padding": "pad"}
MODEL_VARIANTS = ("gpt2", "gemma3")  # 승인 모델에 공개 모델(고정 리비전 해시)을 더하는 판. 판 이름 = engine.PINS 의 이름


def build(source: dict, variants: list[str]) -> dict:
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
        elif v in MODEL_VARIANTS:
            pin = PINS[v]
            for d in src["destinations"]:
                if d["dest_id"] == config.EXT_DEST and not any(m["model_id"] == pin.id for m in d["approved_models"]):
                    d["approved_models"].append({"model_id": pin.id, "file_sha256": pin.weights_sha256, "deepprove_commitment": None})
        else:
            raise SystemExit(f"알 수 없는 판: {v}")
    if variants:
        src["policy_version"] = f"{src['policy_version']}-{'-'.join(SUFFIX[v] for v in variants)}"
        src["description"] = f"실험 정책 판({', '.join(variants)}). lab/tools/policy.py 로 서명했다."
    return src


def parse_pin(value: str) -> tuple[str, int, str]:
    """목적지:key_id:sha256 → (목적지, key_id, sha256). 형식이 틀리면 SystemExit."""
    parts = value.split(":")
    if len(parts) != 3 or not parts[1].isdigit() or not 0 < int(parts[1]) < 256 or len(parts[2]) != 64 or not all(c in "0123456789abcdef" for c in parts[2]):
        raise SystemExit(f"--pin 형식: 목적지:key_id(1~255):sha256(소문자 16진수 64자) ({value!r})")
    return parts[0], int(parts[1]), parts[2]


def set_pins(bundle: dict, pins: list[tuple[str, int, str]]) -> dict:
    """정책 원본의 핀을 바꾼다(PC03 핀 갱신). 원본에 없는 목적지는 받지 않는다. 판 이름에 -pin<key_id> 를 붙인다."""
    for dest_id, key_id, sha in pins:
        rows = [p for p in bundle["transport"]["key_pins"] if p["dest_id"] == dest_id]
        if len(rows) != 1:
            raise SystemExit(f"핀 목록에 없는 목적지: {dest_id}")
        rows[0].update(key_id=key_id, config_sha256=sha)
        bundle["policy_version"] = f"{bundle['policy_version']}-pin{key_id}"
    return bundle


def _issue_of(path: Path) -> int:
    try:
        return int(read_json(path)["issue"])
    except (OSError, ValueError, KeyError, TypeError):
        return 0


def next_issue(state: Path, live: Path) -> int:
    """관리자 폴더의 마지막 번호, 운영 중 판, 기동 때 판 가운데 가장 큰 번호 + 1."""
    return 1 + max(_issue_of(state / "admin" / config.POLICY_ISSUE_FILE), _issue_of(live / BUNDLE_FILE),
                   _issue_of(state / "core" / "policy" / "policy_bundle.json"))


def apply(state: Path, live: Path, variants: list[str], source: Path = SOURCE, pins: list[tuple[str, int, str]] | None = None) -> dict:
    target = live / BUNDLE_FILE
    live.mkdir(parents=True, exist_ok=True)
    if variants == ["default"]:
        variants = []
    kc = base64.b64decode(read_json(state / "egress" / "ohttp_key_config.json")["key_config"])
    src = build(read_json(source), variants)
    src["issue"] = next_issue(state, live)
    bundle = sign_bundle(load_signing_key(state / "admin" / "keys" / "policy_signing.json"),
                         set_pins(finalize_source(src, {config.EXT_DEST: sha256_hex(kc)}), pins or []))
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(json.dumps(bundle, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
    os.replace(tmp, target)
    counter = state / "admin" / config.POLICY_ISSUE_FILE
    counter.write_text(json.dumps({"issue": bundle["issue"]}), encoding="utf-8", newline="\n")
    return bundle


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["apply", "show"])
    ap.add_argument("variants", nargs="*")
    ap.add_argument("--state", default="state")
    ap.add_argument("--live", default=config.POLICY_LIVE_DIR or "state/policy_live")
    ap.add_argument("--pin", action="append", default=[], help="목적지:key_id:sha256 (PC03 핀 갱신)")
    a = ap.parse_args()
    live = Path(a.live)
    if a.cmd == "show":
        target = live / BUNDLE_FILE
        if not target.exists():
            print("운영 중 판 없음(기동 때 판 사용)")
            return
        b = read_json(target)
        print(f"{b['policy_version']} issue={b['issue']} transport.mode={b['transport']['mode']} ohttp_only={b['experiments']['ohttp_only']} "
              f"current_certificate={b['experiments']['current_certificate']}")
        return
    bundle = apply(Path(a.state), live, a.variants, pins=[parse_pin(v) for v in a.pin])
    print(f"적용: {bundle['policy_version']} 발행 번호 {bundle['issue']} (transport.mode={bundle['transport']['mode']}, "
          f"ohttp_only={bundle['experiments']['ohttp_only']}, current_certificate={bundle['experiments']['current_certificate']})")


if __name__ == "__main__":
    main()
