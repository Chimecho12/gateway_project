"""실제 VM 5대(또는 리허설 모의) 배포 묶음과 PC 쪽 시연 조작 도구의 논리(deploy/virtualbox/n2sf.ps1 이 부른다).

PC 에 파이썬을 따로 깔지 않도록 서비스 이미지 컨테이너에서 돈다(저장소를 /work 에 붙임):
  docker run --rm -v <저장소>:/work -w /work n2sf-lab:local python -m lab.tools.vm_bundle <명령> ...

  images  --model gpt2|gemma3|mock              역할별로 docker save 할 이미지 목록(JSON). PowerShell 이 이 목록대로 저장한다
  build   --dist D --model gpt2|gemma3|mock [--rev R]   provision → vm_state split → 묶음(D/vm-bundles/<역할>/)과 관리 PC 폴더(D/pc-state/)
  check   --dist D                              묶음 검사: sha256 목록, 역할마다 자기 열쇠만, 관리 PC 전용 열쇠 없음
  weights --dir lab/models/hf                   GPT-2·distilgpt2·Gemma 3 가중치 해시 대조(JSON)
  policy-draft --pc-state P [--base gpt2|gemma3|mock|gpt2,gemma3] [판 ...]  정책 초안 요청 본문(기본 판 + 주어진 판, 망 없이)
                                                → P/policy_drafts/outgoing.json. n2sf.ps1 이 control 에 초안(관리자 A)·승인(관리자 B)을 보낸다
                                                --base: 운영 중 node 모델에 맞춰 기본 판을 바꾼다(n2sf.ps1 model)
  policy-diff --pc-state P --draft-file F       승인된 초안 상세(F)와 이 PC 의 바탕 판의 차이를 모두 출력(서명하지 않음)
  policy-sign --pc-state P --draft-file F --confirm interactive|yes_flag|self_approved_test
                                                control 의 승인된 초안 상세(F)를 승인서 확인 뒤 서명 → P/policy_live/policy_bundle.json
                                                (확인 방식이 없으면 서명하지 않는다. n2sf.ps1 policy-sign 이 policy-diff 를 보이고 yes 를 받는다)
  terminal-ref --pc-state P --terminal TERM-LAB-002   단말 ID → 참조값(관리 API 경로용 HMAC 값, 원값은 control 에 가지 않는다)
  terminal-sign --pc-state P --draft-file F     control 의 승인된 단말 제어 초안(F)을 승인서 확인 뒤 서명 → P/terminal_policy_live/terminal_policy.json
                                                (n2sf.ps1 terminal 이 gw 의 운영 중 단말 정책 폴더로 보낸다. FR-OPS-05)
  token   --pc-state P --kinds user,experimenter --ttl N   토큰 JSON({"user": ...})을 표준 출력으로(PowerShell 이 받아 화면에 찍지 않고 넘긴다)
  token-env --pc-state P --ttl N [--terminal-id TERM-LAB-002]
                                                회귀·한 요청용 사용자·실험자 토큰 'NAME=값' 두 줄(표준 출력, 화면에 찍지 않는다).
                                                사용자 토큰의 단말 결속(n2sf_tid)은 --terminal-id(기본 TERM-LAB-001). term2 는 단말
                                                인증서 신원이 TERM-LAB-002 라 그 값으로 발급해야 core 가 받는다(아니면 B-AUT)
  admin-tokens --pc-state P --ttl N              관리자 A(작성자)·B(승인자) 토큰을 P/tokens/admin-{a,b}.txt 로(값은 출력하지 않음)
  regress-plan                                  22건 회귀 순서(scripts/suite.sh 와 같은 순서, JSON)

열쇠 배치(deploy/README.md 'VM 별로 받는 열쇠', provision.KEY_PLACEMENT): 각 역할 묶음의 state.tar.gz 에는 그 VM 이 받는
구성요소 폴더만 들어가고, 정책 묶음 서명 열쇠(admin)와 시험 발급자 열쇠(issuer)는 어느 묶음에도 넣지 않고 pc-state 에만 둔다.
정책 판(결정 4): 이 도구는 망 없이 돈다(--network none). 초안 요청 본문을 만들고(policy-draft), n2sf.ps1 이 관리망 control 에
초안·2인 승인을 보낸 뒤 받은 승인 초안을 이 도구가 확인·서명한다(policy-sign). 기동 때 판은 build 가 운영 모델에 맞춘 원본으로
provision 해 승인서 없는 기준 판 하나만 둔다(build 때 따로 서명하지 않는다).
값(열쇠·토큰)은 출력하지 않는다. 파일 이름과 개수만 출력한다.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
import time
from pathlib import Path

from backend.node.serving.engine import HF_BACKENDS, PINS, WEIGHTS_FILE
from backend.node.weights import weights_sha256
from lab import config
from lab.tools import vm_state
from lab.store import read_json
from lab.tools.provision import POLICY_SOURCE
from lab.tools.provision import provision as run_provision

ROOT = Path(__file__).resolve().parents[2]
FORMAT = 1
ROLES = vm_state.VMS  # gw, term, relay, node
SUMS = "SHA256SUMS"
INSTALLER = ROOT / "deploy" / "vm" / "common" / "install-bundle.sh"
MODELS_DIR = Path("lab/models/hf")
SWAP_MODEL = "distilgpt2"
WEIGHT_NAMES = ("gpt2", SWAP_MODEL, "gemma3")  # node 묶음에 넣을 수 있는 고정 리비전 가중치(해시가 맞는 것만)
MODEL_CHOICES = ("gpt2", "gemma3", "mock")  # 설정 파일의 model 값
PC_KEEP = ("admin", "issuer")  # 관리 PC 전용(어느 VM 에도 보내지 않음)
PC_PUBLIC = ("egress/ohttp_key_config.json", "core/policy/policy_bundle.json")  # 정책 서명에 필요한 공개 자료
TERMINAL_LOGIN_FILE = "login/terminal.env"  # 업무 단말 화면 계정 비밀번호(사람이 화면에 넣는다, n2sf.ps1 clip user|experimenter)
TERMINAL_LOGIN_ENV = ("N2SF_KC_PW_LAB_USER", "N2SF_KC_PW_LAB_EXPERIMENTER")
# 코드 묶음(VM 의 ~/n2sf-lab). VM 은 이미지를 받으므로 빌드하지 않는다. compose 파일·덮어쓰기·VM 안 스크립트·붙이는 폴더가 필요하다
CODE_FILES = ("docker-compose.yml", "Dockerfile", "Dockerfile.node", ".dockerignore", "requirements.txt", "requirements-node.txt",
              "requirements-dlp.txt", "pyproject.toml", "README.md")
CODE_DIRS = ("backend", "config", "deploy", "lab", "scripts", "testkit")
CODE_SKIP_DIRS = {"__pycache__", ".pytest_cache", "node_modules", ".run", "state", "secure", "dist", ".cache"}
# 팀 PC 꾸러미와 모의 증명기는 VM 에 보내지 않는다(증명은 팀 PC 에서만, NFR-ENV-11·IF-HW-03. 꾸러미는 lab.tools.teampc_kit 으로 따로)
CODE_SKIP_PREFIX = ("lab/models/hf", "deploy/teampc", "testkit/audit/mock_deepprove")
CODE_SKIP_SUFFIX = (".pyc", ".pyo", ".safetensors", ".bin", ".log")
# DeepProve 실행 파일·키·증명과 감사 묶음·표본(팀 PC 와 core 상태 폴더에만. VM 묶음에 넣지 않고, 들어 있으면 check 가 위반으로 본다)
# 팀 PC 비밀 이름(난수 씨앗·결과 서명 열쇠·옮김 age 열쇠)도 teampc_kit.DENY 와 같이 막는다(W4 C-L7). 가중치(*.safetensors)는
# node 묶음에 들어가야 하므로 여기서는 막지 않는다
DP_DENY = re.compile(r"(^|/)(llm-proof-[^/]*|deep-prove[^/]*|extract-logits[^/]*|bench-llm[^/]*|[^/]+\.(pk|vk|age|agekey)|dp/samples/[^/]+"
                     r"|rng_seed|result_sign\.json)$")
FRONTEND_DIST = Path("frontend/dist")  # gw 의 pathmon·control 이 /ui 로 붙인다(gw 묶음에만)


def role_images(model: str) -> dict[str, list[str]]:
    """역할마다 그 VM 이 쓰는 이미지만(VM 안에서는 빌드하지 않는다). 공개 모델(gpt2·gemma3)은 같은 노드 이미지를 쓴다."""
    node = "n2sf-node:local" if model in HF_BACKENDS else "n2sf-lab:local"
    return {"gw": ["n2sf-lab:local"], "term": ["n2sf-terminal:local"], "term2": ["n2sf-terminal:local"], "relay": ["n2sf-relay-test:local"],
            "node": [node]}


IMAGE_ROLE = {"term2": "term"}  # term-2 는 term-1 과 같은 이미지 묶음(docker save 결과)을 쓴다


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_sums(folder: Path) -> dict[str, str]:
    sums = {p.name: sha256_file(p) for p in sorted(folder.iterdir()) if p.is_file() and p.name != SUMS}
    (folder / SUMS).write_text("".join(f"{v}  {k}\n" for k, v in sums.items()), encoding="utf-8", newline="\n")
    return sums


def read_sums(folder: Path) -> dict[str, str]:
    out = {}
    for line in (folder / SUMS).read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, name = line.split(None, 1)
            out[name.strip().lstrip("*")] = digest
    return out


def verify_sums(folder: Path, hashes: bool = True) -> list[str]:
    """sha256 목록과 다른 파일 이름(빠짐·바뀜·목록에 없는 파일). hashes=False 면 이름만 맞춘다(방금 쓴 목록)."""
    if not (folder / SUMS).is_file():
        return [SUMS]
    listed = read_sums(folder)
    bad = [n for n, d in listed.items() if not (folder / n).is_file() or (hashes and sha256_file(folder / n) != d)]
    extra = [p.name for p in folder.iterdir() if p.is_file() and p.name != SUMS and p.name not in listed]
    return sorted(bad + extra)


def _code_members(include_frontend: bool) -> list[Path]:
    files: list[Path] = [Path(f) for f in CODE_FILES if (ROOT / f).is_file()]
    roots = list(CODE_DIRS) + ([str(FRONTEND_DIST)] if include_frontend else [])
    for top in roots:
        base = ROOT / top
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            rel_dir = Path(dirpath).relative_to(ROOT)
            dirnames[:] = sorted(d for d in dirnames if d not in CODE_SKIP_DIRS and not d.startswith(".")
                                 and not str((rel_dir / d).as_posix()).startswith(CODE_SKIP_PREFIX))
            for name in sorted(filenames):
                rel = rel_dir / name
                if (name == ".env" or name.endswith(CODE_SKIP_SUFFIX) or rel.as_posix().startswith(CODE_SKIP_PREFIX)
                        or DP_DENY.search(rel.as_posix())):
                    continue
                files.append(rel)
    return files


def _normalize(mode_dir: int, mode_file: int, exec_suffix: tuple[str, ...] = (".sh",)):
    def f(info: tarfile.TarInfo) -> tarfile.TarInfo:
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        if info.isdir():
            info.mode = mode_dir
        else:
            info.mode = 0o755 if info.name.endswith(exec_suffix) and mode_file == 0o644 else mode_file
        return info
    return f


def pack_code(out: Path, include_frontend: bool) -> int:
    members = _code_members(include_frontend)
    norm = _normalize(0o755, 0o644)
    with tarfile.open(out, "w:gz", compresslevel=6) as tar:
        for rel in members:
            tar.add(ROOT / rel, arcname=rel.as_posix(), recursive=False, filter=norm)
    return len(members)


PUBLIC_DIRS = ("policy_live", "terminal_policy_live")  # 운영 중 정책 폴더(PC 가 서명한 공개 문서, SSH 사용자가 바꿔 넣는다)


def pack_state(vm_root: Path, out: Path) -> list[str]:
    """그 VM 의 상태 폴더를 state/ 아래로. 비밀은 0700/0600, 운영 중 정책 폴더(공개 서명 묶음·서명 단말 정책)는 0755/0644.
    state/ 자체는 0711: 소유자(10001)가 아닌 SSH 사용자가 목록은 못 보고 자기 소유 state/policy_live·terminal_policy_live 로만
    지나간다. 운영 중 정책 폴더는 SSH 사용자 소유라 컨테이너(10001)가 읽으려면 다른 사용자 읽기가 열려 있어야 한다."""
    root = _normalize(0o711, 0o600, ())
    secret = _normalize(0o700, 0o600, ())
    public = _normalize(0o755, 0o644, ())
    names = []
    with tarfile.open(out, "w:gz", compresslevel=6) as tar:
        tar.add(vm_root, arcname="state", recursive=False, filter=root)
        for path in sorted(vm_root.rglob("*")):
            rel = path.relative_to(vm_root).as_posix()
            is_public = rel.split("/", 1)[0] in PUBLIC_DIRS
            tar.add(path, arcname=f"state/{rel}", recursive=False, filter=public if is_public else secret)
            names.append(rel)
    return names


def gzip_file(src: Path, dst: Path) -> None:
    with src.open("rb") as fin, gzip.open(dst, "wb", compresslevel=1) as fout:
        shutil.copyfileobj(fin, fout, length=4 << 20)


def weights_status(models: Path) -> dict[str, dict]:
    """고정 리비전 가중치 해시 대조(JSON). 키는 engine.PINS 의 이름, folder 는 lab/models/hf 아래 폴더 이름."""
    out = {}
    for name in WEIGHT_NAMES:
        pin = PINS[name]
        w = models / pin.dir_name / WEIGHTS_FILE
        if not w.is_file():
            out[name] = {"present": False, "ok": False, "folder": pin.dir_name, "gated": pin.gated}
            continue
        sha = weights_sha256(w)
        out[name] = {"present": True, "ok": sha == pin.weights_sha256, "sha256": sha, "revision": pin.revision, "folder": pin.dir_name,
                     "gated": pin.gated}
    return out


def pack_models(models: Path, out: Path, names: list[str]) -> list[str]:
    """고정 리비전 가중치(해시 확인된 것만)를 lab/models/hf/<폴더>/ 아래로. 모델마다 정해 둔 파일(Pin.files)만 넣는다
    (내려받기 도구의 .cache·토큰은 넣지 않는다). 이미 압축된 파일이라 압축하지 않는다."""
    norm = _normalize(0o755, 0o644, ())
    packed = []
    with tarfile.open(out, "w") as tar:
        for name in names:
            pin = PINS[name]
            for f in pin.files:
                p = models / pin.dir_name / f
                if p.is_file():
                    tar.add(p, arcname=f"{MODELS_DIR.as_posix()}/{pin.dir_name}/{f}", recursive=False, filter=norm)
            if name == "gemma3":
                tar.add(ROOT / "deploy/vm/node/NOTICE", arcname=(MODELS_DIR / "NOTICE").as_posix(), filter=norm)
            packed.append(name)
    return packed


def secrets_in(names: list[str]) -> dict[str, list[str]]:
    """상태 폴더 상대 경로 목록 → {VM: 그 VM 전용 비밀 중 들어 있는 것}."""
    table = vm_state.secrets_by_vm()
    present = set(names)
    return {vm: [rel for rel in rels if rel in present] for vm, rels in table.items()}


def state_names(tar_path: Path) -> list[str]:
    with tarfile.open(tar_path, "r:gz") as tar:
        return [m.name[len("state/"):] for m in tar.getmembers() if m.name.startswith("state/")]


def make_pc_state(master: Path, pc: Path) -> None:
    for comp in PC_KEEP:
        shutil.copytree(master / comp, pc / comp)
    for rel in PC_PUBLIC:
        (pc / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(master / rel, pc / rel)
    (pc / "policy_live").mkdir(parents=True, exist_ok=True)
    (pc / "terminal_policy_live").mkdir(parents=True, exist_ok=True)  # 관리 PC 가 서명한 단말 정책(gw 로 보내기 전 사본)
    write_terminal_login(master, pc)


def write_terminal_login(master: Path, pc: Path) -> None:
    """업무 단말 화면 로그인 비밀번호(lab-user·lab-experimenter 만)를 관리 PC 에 둔다. 관리자 계정 비밀번호는 옮기지 않는다.
    term VM 에는 원문 없이 scrypt 대조값(state/terminal/login/accounts.json)만 간다."""
    env = master / "iam" / "keycloak.env"
    if not env.is_file():
        return
    lines = [line for line in env.read_text(encoding="utf-8").splitlines() if line.split("=", 1)[0] in TERMINAL_LOGIN_ENV]
    out = pc / TERMINAL_LOGIN_FILE
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    os.chmod(out, 0o600)


def base_variants(model: str) -> list[str]:
    """'gpt2' | 'gemma3' | 'mock' 또는 바꾸는 동안 둘 다 승인하는 'gpt2,gemma3' → 기본 판(공개 모델 판 이름들)."""
    parts = [p.strip() for p in model.split(",") if p.strip()]
    if not parts or any(p not in MODEL_CHOICES for p in parts):
        raise ValueError(f"모르는 모델: {model}")
    return [p for p in HF_BACKENDS if p in parts]


def set_policy_base(pc: Path, model: str) -> None:
    """운영 중 node 모델에 맞춘 기본 판. gpt2·gemma3 면 그 고정 해시를 승인 모델에 더하고, mock 이면 원래 승인 목록(모의 모델)만.
    공개 모델끼리 바꾸는 동안은 'gpt2,gemma3'(둘 다 승인)을 거친다(n2sf.ps1 model). 뒤의 정책 서명(경로 ②·회귀·reset)이 모두
    이 기본 판 위에 선다. 승인 목록에 없는 모델은 어느 쪽이든 D-DRF 다."""
    variants = base_variants(model)
    (pc / "policy_base.json").write_text(json.dumps({"variants": variants}), encoding="utf-8", newline="\n")


DRAFT_OUT = "policy_drafts/outgoing.json"


def policy_order(pc: Path, variants: list[str]) -> list[str]:
    """주어진 판 + 기본 판(pc/policy_base.json, 예: gpt2)."""
    base = json.loads((pc / "policy_base.json").read_text(encoding="utf-8")).get("variants", []) if (pc / "policy_base.json").is_file() else []
    return [v for v in variants if v != "default"] + [v for v in base if v not in variants]


def policy_draft(pc: Path, variants: list[str]) -> tuple[dict, Path]:
    """초안 요청 본문({"proposed", "reason", "origin": "tool"})을 pc/policy_drafts/outgoing.json 에 쓴다(망 없이)."""
    from lab.tools import policy as policy_tool

    order = policy_order(pc, variants)
    proposed = policy_tool.proposed_content(pc, order, POLICY_SOURCE)
    body = {"proposed": proposed, "reason": f"관리 PC(n2sf.ps1) 판: {', '.join(order) or 'default'}", "origin": "tool"}
    out = pc / DRAFT_OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8", newline="\n")
    return body, out


def policy_diff(pc: Path, draft_file: Path) -> int:
    """승인된 초안 상세의 내용을 이 PC 의 바탕 판과 직접 비교해 변경점을 모두 출력한다(서명하지 않는다, W4 A-H1).
    n2sf.ps1 policy-sign 이 이 출력을 보인 뒤 사람에게 확인을 받고 policy-sign --confirm 으로 서명한다."""
    from lab.tools import policy as policy_tool

    detail = json.loads(draft_file.read_text(encoding="utf-8-sig"))
    proposed, approval = detail.get("proposed"), detail.get("approval")
    if not isinstance(proposed, dict) or not isinstance(approval, dict):
        print("승인되지 않은 초안이다(2인 승인 뒤에만 서명한다)")
        return 3
    changes, seen = policy_tool.local_changes(pc, pc / "policy_live", proposed, approval.get("base_issue"))
    policy_tool.show_changes(changes, seen)
    return 0


def policy_sign(pc: Path, draft_file: Path, confirm: str | None = None) -> dict:
    """control 의 승인된 초안 상세를 승인서 확인 뒤 서명해 pc/policy_live 에 쓴다(lab.tools.policy.sign_approved).
    이 도구는 컨테이너에서 출력만 보이므로 묻지 않는다: confirm(interactive = n2sf.ps1 이 차이를 보이고 yes 를 받았다, yes_flag,
    self_approved_test = 시험 자동 승인)이 없으면 서명하지 않는다."""
    from lab.tools import policy as policy_tool

    detail = json.loads(draft_file.read_text(encoding="utf-8-sig"))
    return policy_tool.sign_approved(pc, pc / "policy_live", detail, actor="pc-admin", confirm=confirm)


def terminal_sign(pc: Path, draft_file: Path, self_approved: bool = False) -> dict:
    """control 의 승인된 단말 초안 상세를 승인서 확인 뒤 서명해 pc/terminal_policy_live 에 쓴다(lab.tools.terminal_ctl.sign_approved).
    인증서 폐기면 pc/admin/pki 의 폐기 목록을 다시 서명한다(VM 에는 서명 단말 정책이 곧바로 폐기를 알린다)."""
    from lab.tools import terminal_ctl

    detail = json.loads(draft_file.read_text(encoding="utf-8-sig"))
    return terminal_ctl.sign_approved(pc, pc / "terminal_policy_live", detail, actor="pc-admin", crl_roots=[], self_approved=self_approved)


def build(dist: Path, model: str, rev: str = "", force: bool = False) -> int:
    bundles, pc, work = dist / "vm-bundles", dist / "pc-state", dist / "work"
    if bundles.exists() and any(bundles.iterdir()) and not force:
        print(f"묶음이 이미 있다: {bundles} (다시 만들려면 -Force)")
        return 0
    images_dir = work / "images"
    missing = sorted({IMAGE_ROLE.get(r, r) for r in ROLES if not (images_dir / f"{IMAGE_ROLE.get(r, r)}.tar").is_file()})
    if missing:
        print(f"docker save 결과가 없다: {', '.join(missing)} ({images_dir})")
        return 2
    for d in (bundles, pc):
        if d.exists():
            shutil.rmtree(d)
    for d in (work / "master", work / "vms"):
        if d.exists():
            shutil.rmtree(d)
    t0 = time.monotonic()
    # 기동 때 판(기준 판)을 운영 모델에 맞춘 원본으로 provision 한다(gpt2·gemma3 면 그 고정 해시를 승인 모델에 더한 판).
    # 승인서 없이 서명되는 판은 이것 하나뿐이고, 운영 중 판은 모두 control 초안 → 2인 승인 → 관리 PC 서명을 거친다(결정 4)
    from lab.tools import policy as policy_tool

    work.mkdir(parents=True, exist_ok=True)
    source = work / "policy_source.json"
    source.write_text(json.dumps(policy_tool.baseline_source(read_json(POLICY_SOURCE), base_variants(model)), ensure_ascii=False),
                      encoding="utf-8", newline="\n")
    summary = run_provision(ROOT / "lab" / "datasets", work / "master", source)
    vm_state.split(work / "master", work / "vms")
    make_pc_state(work / "master", pc)
    models = ROOT / MODELS_DIR
    ws = weights_status(models)
    hf = model in HF_BACKENDS
    use_hf = hf and ws[model]["ok"]
    set_policy_base(pc, model)
    policy_version = summary["policy_version"]  # 가중치가 없어 모의 모델로 물러나도 모의 모델은 원래 승인돼 있다
    created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for role in ROLES:
        t_role = time.monotonic()
        out = bundles / role
        out.mkdir(parents=True)
        n_code = pack_code(out / "code.tar.gz", include_frontend=(role == "gw"))
        names = pack_state(work / "vms" / role, out / "state.tar.gz")
        gzip_file(images_dir / f"{IMAGE_ROLE.get(role, role)}.tar", out / "images.tar.gz")
        model_info = None
        if role == "node" and hf:
            # 해시가 맞는 공개 모델 가중치를 모두 넣는다: 열쇠를 바꾸지 않는 model gpt2|gemma3|mock 바꾸기가 묶음을 다시 만들지 않게.
            # Gemma 3 는 토큰이 있는 PC 에서 받은 경우에만 있다(없어도 다른 모델 묶음은 만든다)
            have = [n for n in WEIGHT_NAMES if ws[n]["ok"]]
            if have:
                pack_models(models, out / "models.tar", have)
            model_info = {"backend": model if use_hf else "mock(가중치 없음)", "weights": have}
        shutil.copy2(INSTALLER, out / INSTALLER.name)
        own = secrets_in(names)[role]
        manifest = {"format": FORMAT, "role": role, "created": created, "source_rev": rev, "model": model, "model_info": model_info,
                    "images": role_images(model)[role], "code_files": n_code, "secrets": own,
                    "policy_version": policy_version if role == "gw" else None}
        (out / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
        write_sums(out)
        size = sum(p.stat().st_size for p in out.iterdir() if p.is_file())
        print(f"{role}: 코드 {n_code}개, 상태 {len(names)}개(자기 비밀 {len(own)}개), 이미지 {', '.join(manifest['images'])}"
              f"{', 가중치 ' + ','.join(model_info['weights']) if model_info and model_info['weights'] else ''}, {size / 1e6:.0f}MB"
              f", {time.monotonic() - t_role:.0f}초")
    if hf and not use_hf:
        print(f"경고: {PINS[model].display} 가중치가 없거나 해시가 달라 node 는 모의 모델로 물러난다(status 에 표시)")
    shutil.rmtree(work)
    rc = check(dist, hashes=False)  # 방금 쓴 sha256 목록을 다시 읽지 않는다(VM 의 install-bundle.sh 가 받은 뒤 확인한다)
    print(f"묶음 완료: {bundles} (관리 PC 전용 열쇠는 {pc} 에만, {time.monotonic() - t0:.0f}초)")
    return rc


def code_names(path: Path) -> list[str]:
    if not path.is_file():
        return []
    with tarfile.open(path, "r:gz") as tar:
        return tar.getnames()


def check(dist: Path, hashes: bool = True) -> int:
    bundles, pc = dist / "vm-bundles", dist / "pc-state"
    fail = 0
    for role in ROLES:
        folder = bundles / role
        if not folder.is_dir():
            print(f"{role}: 묶음 없음")
            fail += 1
            continue
        bad = verify_sums(folder, hashes)
        names = state_names(folder / "state.tar.gz")
        found = secrets_in(names)
        foreign = [rel for vm, rels in found.items() if vm != role for rel in rels]
        pc_dirs = [n for n in names if n.split("/")[0] in PC_KEEP]
        pc_dirs += [n for n in names + code_names(folder / "code.tar.gz") if DP_DENY.search(n)]  # DeepProve 산출물·감사 묶음
        own_need = [r for r in vm_state.secrets_by_vm()[role] if not r.startswith("iam/")]
        own_missing = [r for r in own_need if r not in found[role]]
        ok = not bad and not foreign and not pc_dirs and not own_missing
        sums = ("일치" if hashes else "목록 작성") if not bad else "불일치 " + ",".join(bad)
        print(f"{role}: sha256 {sums}, 자기 열쇠 {len(found[role])}개, "
              f"다른 VM 열쇠 {len(foreign)}건, 관리 PC 전용 {len(pc_dirs)}건  {'정상' if ok else '위반'}")
        for rel in foreign + pc_dirs:
            print(f"  들어 있으면 안 되는 것: {rel}")
        for rel in own_missing:
            print(f"  빠진 자기 열쇠: {rel}")
        fail += 0 if ok else 1
    pc_need = [r for r in vm_state.secrets_by_vm()["pc"]]
    pc_missing = [r for r in pc_need if not (pc / r).is_file()]
    print(f"관리 PC(pc-state): 전용 열쇠 {len(pc_need) - len(pc_missing)}/{len(pc_need)}  {'정상' if not pc_missing else '빠짐 ' + ','.join(pc_missing)}")
    return 1 if fail or pc_missing else 0



def zones(listing: Path) -> int:
    """배포된 VM 상태 폴더의 파일 이름 목록(<역할>.txt, n2sf-vm.sh keys)을 영역별 열쇠 배치와 대조한다(NFR-SEC-11). 값은 보지 않는다."""
    table = vm_state.secrets_by_vm()
    files = sorted(Path(listing).glob("*.txt"))
    if not files:
        print("VM 목록이 없다")
        return 1
    fail = 0
    for f in files:
        role = f.stem
        if role not in table or role == "pc":
            print(f"{role}: 모르는 역할")
            fail += 1
            continue
        names = [n.strip() for n in f.read_text(encoding="utf-8-sig").splitlines() if n.strip()]
        found = secrets_in(names)
        foreign = [rel for vm, rels in found.items() if vm != role for rel in rels]
        pc_only = [n for n in names if n.split("/")[0] in PC_KEEP]
        dp = [n for n in names if DP_DENY.search(n)]
        missing = [r for r in table[role] if not r.startswith("iam/") and r not in found[role]]
        ok = not foreign and not pc_only and not dp and not missing
        print(f"{role}: 파일 {len(names)}개, 자기 열쇠 {len(found[role])}개, 다른 영역 열쇠 {len(foreign)}건, 관리 PC 전용 {len(pc_only)}건, "
              f"DeepProve 산출물 {len(dp)}건  {'정상' if ok else '위반'}")
        for rel in sorted(set(foreign + pc_only + dp)):
            print(f"  들어 있으면 안 되는 것: {rel}")
        for rel in missing:
            print(f"  빠진 자기 열쇠: {rel}")
        fail += 0 if ok else 1
    return 1 if fail else 0

REGRESS_IDS = ["A01", *[f"B{i:02d}" for i in range(1, 14)], "C01"]


def regress_plan() -> dict:
    """scripts/suite.sh 와 같은 순서. 정책 판은 관리 PC 에서 서명해 gw 로 보낸다(policy), 나머지는 VM 별 SSH 한 번씩."""
    relay = lambda m: {"vm": "relay", "sub": ["ctl", "relay", "mode", m]}  # noqa: E731
    node = lambda m: {"vm": "node", "sub": ["ctl", "node", "mode", m]}  # noqa: E731
    run = lambda *ids, exp=False: {"vm": "term1", "sub": ["run", *ids] + (["--experimenter"] if exp else []), "tokens": True}  # noqa: E731
    steps = [
        relay("normal"), node("normal"),
        run(*REGRESS_IDS),
        {"policy": ["plain_allowed"]},
        run("C02", exp=True),
        relay("tamper_request"), run("C03"), run("C06", exp=True),
        {"policy": []},
        relay("tamper_response"), run("C04"),
        relay("replay"), run("C05"),
        relay("normal"),
        node("swap_response"), run("C07"),
        node("normal"),
        {"vm": "relay", "sub": ["bypass"], "row": "C08"},
    ]
    final = [relay("normal"), node("normal"), {"policy": []}]
    return {"steps": steps, "finally": final, "expect": 22}


def _mint(pc: Path, kind: str, ttl: int, terminal_id: str | None = None) -> str:
    from lab.tools import issuer
    from lab.tools.token import mint_kind

    return mint_kind(issuer.load_private(pc / "issuer"), kind, ttl=ttl, terminal_id=terminal_id)


def _secure_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    os.replace(tmp, path)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("images")
    s.add_argument("--model", default="gpt2", choices=list(MODEL_CHOICES))
    s = sub.add_parser("build")
    s.add_argument("--dist", required=True, type=Path)
    s.add_argument("--model", default="gpt2", choices=list(MODEL_CHOICES))
    s.add_argument("--rev", default="")
    s.add_argument("--force", action="store_true")
    s = sub.add_parser("check")
    s.add_argument("--dist", required=True, type=Path)
    s = sub.add_parser("zones", help="배포된 VM 상태 폴더 이름 목록(<역할>.txt) ↔ 영역별 열쇠 배치(NFR-SEC-11)")
    s.add_argument("--listing", required=True, type=Path)
    s = sub.add_parser("weights")
    s.add_argument("--dir", default=str(MODELS_DIR), type=Path)
    s = sub.add_parser("policy-draft")
    s.add_argument("--pc-state", required=True, type=Path)
    s.add_argument("--base", help="기본 판을 이 모델에 맞춰 바꾼 뒤 초안(n2sf.ps1 model): gpt2 | gemma3 | mock | gpt2,gemma3(바꾸는 동안)")
    s.add_argument("variants", nargs="*")
    s = sub.add_parser("policy-diff", help="승인된 초안과 이 PC 의 바탕 판의 차이(서명하지 않음)")
    s.add_argument("--pc-state", required=True, type=Path)
    s.add_argument("--draft-file", required=True, type=Path)
    s = sub.add_parser("policy-sign")
    s.add_argument("--pc-state", required=True, type=Path)
    s.add_argument("--draft-file", required=True, type=Path)
    s.add_argument("--confirm", choices=["interactive", "yes_flag", "self_approved_test"], default=None,
                   help="서명 전 확인 방식(없으면 서명하지 않는다). self_approved_test 는 N2SF_LAB_ONLY=1 에서만")
    s = sub.add_parser("terminal-ref", help="단말 ID → 참조값(HMAC, 관리 API 경로에 쓴다)")
    s.add_argument("--pc-state", required=True, type=Path)
    s.add_argument("--terminal", required=True)
    s = sub.add_parser("terminal-sign", help="승인된 단말 제어 초안을 승인서 확인 뒤 서명(pc-state/terminal_policy_live)")
    s.add_argument("--pc-state", required=True, type=Path)
    s.add_argument("--draft-file", required=True, type=Path)
    s.add_argument("--self-approved-test", action="store_true", help="시험용 자동 2인 승인으로 온 초안(N2SF_LAB_ONLY=1 에서만)")
    s = sub.add_parser("token")
    s.add_argument("--pc-state", required=True, type=Path)
    s.add_argument("--kinds", default="user,experimenter", help="쉼표 구분: user, experimenter, admin-author(관리자 A), admin(관리자 B)")
    s.add_argument("--ttl", type=int, default=10800)
    s = sub.add_parser("token-env")
    s.add_argument("--pc-state", required=True, type=Path)
    s.add_argument("--ttl", type=int, default=900)
    s.add_argument("--terminal-id", default=None, help="사용자 토큰의 단말 결속(n2sf_tid). 기본 TERM-LAB-001, term2 는 TERM-LAB-002")
    s = sub.add_parser("admin-tokens")
    s.add_argument("--pc-state", required=True, type=Path)
    s.add_argument("--ttl", type=int, default=10800)
    sub.add_parser("regress-plan")
    a = ap.parse_args()
    if a.cmd == "images":
        print(json.dumps(role_images(a.model)))
    elif a.cmd == "build":
        sys.exit(build(a.dist, a.model, a.rev, a.force))
    elif a.cmd == "check":
        sys.exit(check(a.dist))
    elif a.cmd == "zones":
        sys.exit(zones(a.listing))
    elif a.cmd == "weights":
        print(json.dumps(weights_status(a.dir)))
    elif a.cmd == "policy-draft":
        if a.base:
            try:
                set_policy_base(a.pc_state, a.base)
            except ValueError as exc:
                sys.exit(f"{exc} (gpt2 | gemma3 | mock | gpt2,gemma3)")
        body, _ = policy_draft(a.pc_state, list(a.variants))
        b = body["proposed"]
        models = ",".join(m["model_id"] for d in b.get("destinations", []) if d.get("dest_id") == "ext-ai" for m in d.get("approved_models", []))
        print(f"초안 요청: {b['policy_version']} (transport.mode={b['transport']['mode']}, ohttp_only={b['experiments']['ohttp_only']}, "
              f"ext-ai 승인 모델 {models or '-'}) → {DRAFT_OUT}")
    elif a.cmd == "policy-diff":
        sys.exit(policy_diff(a.pc_state, a.draft_file))
    elif a.cmd == "policy-sign":
        b = policy_sign(a.pc_state, a.draft_file, a.confirm)
        models = ",".join(m["model_id"] for d in b.get("destinations", []) if d.get("dest_id") == "ext-ai" for m in d.get("approved_models", []))
        print(f"서명: {b['policy_version']} 발행 번호 {b['issue']} 초안 {b['approval']['draft_id']} (transport.mode={b['transport']['mode']}, "
              f"ohttp_only={b['experiments']['ohttp_only']}, ext-ai 승인 모델 {models or '-'})")
    elif a.cmd in ("terminal-ref", "terminal-sign"):
        from lab.tools import terminal_ctl
        from lab.tools.policy import PolicyToolError

        try:
            if a.cmd == "terminal-ref":
                print(terminal_ctl.resolve_ref(a.pc_state, a.terminal, None))
            else:
                print("서명: " + terminal_ctl.summary(terminal_sign(a.pc_state, a.draft_file, a.self_approved_test)))
        except (PolicyToolError, OSError, ValueError, KeyError) as exc:
            sys.exit(f"단말 제어 실패: {exc}")
    elif a.cmd == "token":
        kinds = [k.strip() for k in a.kinds.split(",") if k.strip()]
        bad = [k for k in kinds if k not in config.TOKEN_ENV]
        if bad or not kinds:
            sys.exit(f"알 수 없는 토큰 종류: {','.join(bad) or '(없음)'}")
        print(json.dumps({k: _mint(a.pc_state, k, a.ttl) for k in kinds}))
    elif a.cmd == "token-env":
        tid = a.terminal_id
        if tid is not None and not re.fullmatch(r"TERM-[A-Z0-9-]{1,40}", tid):
            sys.exit(f"단말 ID 형식이 아니다: {tid} (예: TERM-LAB-002)")
        for kind in ("user", "experimenter"):
            print(f"{config.TOKEN_ENV[kind]}={_mint(a.pc_state, kind, a.ttl, tid)}")
    elif a.cmd == "admin-tokens":
        for name, kind in (("admin-a.txt", "admin-author"), ("admin-b.txt", "admin")):
            _secure_write(a.pc_state / "tokens" / name, _mint(a.pc_state, kind, a.ttl))
        print(f"관리자 토큰 2개(A=작성자, B=승인자, 수명 {a.ttl}초)를 {a.pc_state / 'tokens'} 에 썼다(값은 출력하지 않음)")
    elif a.cmd == "regress-plan":
        print(json.dumps(regress_plan(), ensure_ascii=False))


if __name__ == "__main__":
    main()
