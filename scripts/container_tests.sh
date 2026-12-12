#!/usr/bin/env bash
# 단말 소켓과 노드 모델 시험을 기존 서비스 이미지에서 실행한다.
# pytest 설치에 인터넷이 필요하다. 이미지가 없으면 빌드하므로 발표 직전에는 실행하지 않는다.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export MSYS_NO_PATHCONV=1
WORK=.run/container_tests
FILTER='label=n2sf.check.kind=container-tests'
PY=${PYTHON:-python3}
if [ -z "${PYTHON:-}" ] && [ -x .venv/Scripts/python.exe ]; then PY=.venv/Scripts/python; fi
if [ -z "${PYTHON:-}" ] && [ -x .venv/bin/python ]; then PY=.venv/bin/python; fi
source scripts/check_cleanup.sh

if [ "${1:-}" = --down ]; then
  check_cleanup_owned "$FILTER" "$FILTER"
  exit $?
fi
if [ "$#" -ne 0 ]; then
  echo '사용: bash scripts/container_tests.sh [--down]' >&2
  exit 2
fi

fail=0
skip=0
owned=0
finish() {
  local rc=$?
  if [ "$rc" -ne 0 ] && [ "$fail" -eq 0 ]; then fail=1; fi
  if [ "$owned" = 1 ] && ! check_cleanup_owned "$FILTER" "$FILTER"; then fail=$((fail + 1)); fi
  echo "=== container_tests 결과 fail=$fail skip=$skip"
  [ "$fail" -eq 0 ] && exit 0
  exit 1
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
echo '[사전 점검] pytest 설치에 인터넷이 필요하다. 이미지가 없으면 빌드하므로 발표 직전에는 실행하지 않는다.'
docker info --format '{{.ServerVersion}}' >/dev/null || exit 1
containers=$(docker ps -aq --filter "$FILTER") || exit 1
networks=$(docker network ls -q --filter "$FILTER") || exit 1
if [ -e "$WORK" ] || [ -L "$WORK" ] || [ -n "$containers$networks" ]; then
  echo '이전 시험의 자원이 남아 있다. 실행이 끝난 뒤 --down 으로 정리한다.' >&2
  exit 1
fi
mkdir -p .run && mkdir "$WORK" || exit 1
check_owner_init || exit 1
owned=1
root=$(pwd -P)
if command -v cygpath >/dev/null; then root=$(cygpath -m "$root") || exit 1; fi

ensure_image() {
  local image=$1
  shift
  if ! docker image inspect "$image" >/dev/null 2>&1; then
    echo "[사전 점검] 시험 이미지 $image 가 없어 빌드한다."
    docker build -t "$image" "$@" .
  fi
}

run_tests() {
  local suite=$1 image=$2 tests=$3 rc skipped counts
  docker run -i --read-only --tmpfs /tmp:exec,mode=1777 --cap-drop ALL --security-opt no-new-privileges \
    --label n2sf.check.kind=container-tests --label "n2sf.check.owner=$N2SF_CHECK_OWNER" \
    -v "$root:/work:ro" -w /work -e PYTHONDONTWRITEBYTECODE=1 -e OMP_NUM_THREADS=1 -e MKL_NUM_THREADS=1 \
    "$image" sh -s -- "$suite" "$tests" <<'SH' | tee "$WORK/$suite.log"
set -eu
if ! python -c 'import pytest' >/dev/null 2>&1; then
  echo '[사전 점검] 이미지에 pytest 가 없다. 인터넷에서 받아 컨테이너 임시 폴더에 설치한다.'
fi
if [ "$1" = node ]; then
  python -c 'from transformers import Gemma3ForCausalLM; import torch'
  weights=/work/lab/models/hf/gemma-3-270m-it
  if [ -f "$weights/model.safetensors" ]; then export N2SF_GEMMA3_DIR="$weights"; fi
  # 실제 GPT-2 heavy 시험(EV04 순수 탐욕, 결정 7). 가중치가 없으면 그 시험만 건너뛴다
  for m in gpt2 distilgpt2; do
    if [ -f "/work/lab/models/hf/$m/model.safetensors" ]; then
      [ "$m" = gpt2 ] && export N2SF_GPT2_DIR="/work/lab/models/hf/$m"
      [ "$m" = distilgpt2 ] && export N2SF_DISTILGPT2_DIR="/work/lab/models/hf/$m"
    fi
  done
fi
python -m pip install --disable-pip-version-check --no-cache-dir --target /tmp/pytest 'pytest>=8,<10'
export PYTHONPATH=/tmp/pytest:/work
rc=0
# shellcheck disable=SC2086  # 시험 파일 여러 개를 공백으로 나눠 넘긴다
python -m pytest -vv -rs -p no:cacheprovider --junitxml=/tmp/results.xml $2 || rc=$?
if [ -f /tmp/results.xml ]; then
  python - <<'PY'
import xml.etree.ElementTree as ET

tests = ET.parse("/tmp/results.xml").getroot()
failed = 0
for case in tests.iter("testcase"):
    skip = case.find("skipped")
    if skip is not None:
        print(f"=== container_tests skip {case.attrib['classname']}::{case.attrib['name']} ({skip.get('message', '')})")
    if case.find("failure") is not None or case.find("error") is not None:
        failed += 1
    for prop in case.iter("property"):  # 잰 값(예: EV04 출력 토큰 수)
        print(f"=== container_tests prop {case.attrib['name']} {prop.get('name')}={prop.get('value')}")
print(f"=== container_tests failed {failed}")
PY
fi
exit "$rc"
SH
  rc=${PIPESTATUS[0]}
  skipped=$(grep -c '^=== container_tests skip ' "$WORK/$suite.log")
  skip=$((skip + skipped))
  counts=$(awk '/^=== container_tests failed [0-9]+$/ { n=$NF } END { print n+0 }' "$WORK/$suite.log")
  if [ "$rc" -ne 0 ] && [ "$counts" -eq 0 ]; then counts=1; fi
  fail=$((fail + counts))
}

if ensure_image n2sf-terminal:local --target terminal; then
  run_tests terminal n2sf-terminal:local testkit/scenarios/test_termui.py
else
  fail=$((fail + 1))
fi
if ensure_image n2sf-node:local -f Dockerfile.node; then
  run_tests node n2sf-node:local "testkit/scenarios/test_gemma3.py testkit/scenarios/test_serving.py testkit/scenarios/test_prompt_builder.py"
else
  fail=$((fail + 1))
fi
