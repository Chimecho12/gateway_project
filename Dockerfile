# 공통 서비스 이미지와 단말·릴레이 실습용 빌드 목표.
# 기반 이미지는 다이제스트로 고정한다(NFR-MAI-07, R2-M7). 바꿀 때는 Dockerfile.node 의 BASE, deploy/vm/sim/Dockerfile.nettools,
# docs/versions.md 를 함께 바꾼다. 상태·비밀·가상환경·node_modules·내려받은 가중치는 .dockerignore 로 빌드 문맥에서 뺀다.
# 비root(uid 10001)로 실행한다. compose 가 /data/* 와 /obs 아래 필요한 쓰기 폴더를 붙인다. /policy 와 루트는 읽기 전용이다.
FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b AS services
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend ./backend
COPY config ./config
COPY lab/__init__.py lab/config.py lab/store.py ./lab/
COPY lab/models/*.weights.json ./lab/models/
COPY lab/services ./lab/services
COPY lab/tools/__init__.py lab/tools/healthcheck.py lab/tools/ctl.py lab/tools/tcp_gate.py lab/tools/dp_xfer.py ./lab/tools/
# 루트가 읽기 전용이고 PYTHONDONTWRITEBYTECODE=1 이라 실행 중에는 .pyc 를 쓰지 못한다. 빌드 때 미리 컴파일해 둔다
RUN python -m compileall -q backend config lab \
 && useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin n2sf
USER 10001:10001

FROM services AS terminal
COPY lab/terminal ./lab/terminal
# 모의 단말 에이전트(UEM 모사, FR-LAB-02). 단말 이미지로 따로 띄운다(terminal_agent). 단말 컨테이너는 그대로 읽기 전용·능력 없음
COPY lab/agent ./lab/agent
COPY lab/tools/kc_token.py ./lab/tools/
COPY testkit/clients/manifest_client.py ./testkit/clients/
# 업무 단말 화면(lab.terminal.termui) 자산. control 이 /ui 를 N2SF_UI_DIR 로 내는 것과 같은 배치(/ui/<화면>/index.html, /ui/assets).
# 호스트에서 cd frontend && npm run build 로 만든 dist 의 termui 와 assets(수백 KB)만 넣는다(.dockerignore 가 나머지 frontend 를 뺀다).
# 빌드 전이면 비어 있고, 그때는 termui 건강 확인(check)이 실패해 알린다. 앱 폴더(/app) 밖에 둔다.
COPY frontend/dist/termu[i] /ui/termui/
COPY frontend/dist/asset[s] /ui/assets/
ENV N2SF_UI_DIR=/ui

# 단말 방화벽 적용기(lab.agent.applier, FR-ICN-04·07, plan D-4 모의). 단말 이미지에 nft 명령만 더한다. compose 의 terminal_fw 가
# 능력 NET_ADMIN 하나·읽기 전용 루트·새 권한 금지로, 단말 컨테이너의 망을 같이 써서(network_mode) 그 망 이름공간에만 건다.
# nft 가 능력을 쓰려면 uid 0 으로 돈다(능력은 NET_ADMIN 하나). 실제 VM 은 이 이미지 대신 호스트 서비스(n2sf-term-fw.service)를 쓴다
FROM terminal AS terminal-fw
USER 0:0
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables \
 && rm -rf /var/lib/apt/lists/*

FROM services AS relay-test
COPY lab/tools/bypass.py ./lab/tools/

FROM services AS runtime
