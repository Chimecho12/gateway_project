#!/usr/bin/env bash
# local_up.sh로 띄운 서비스(core, egress, relay A·B, node, node_int, dlp, pathmon, control, 에이전트 수신)와 업무 단말 화면(termui),
# 모의 단말 에이전트를 끈다.
cd "$(dirname "$0")/.."
for f in .run/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; rm -f "$f"; done
echo "서비스를 껐습니다."
