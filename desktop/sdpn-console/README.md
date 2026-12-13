# N2SF Hybrid Console(관제 데스크톱 앱)

실행하면 이 PC 의 환경을 점검하고, 갖춰져 있으면 하이브리드 AI 게이트웨이를 구동한 뒤 관제 대시보드를 앱 창으로 연다.
쓰는 법은 `docs/hybrid_gateway.md` 3절에 있다.

| 점검 | 확인 방법 |
| --- | --- |
| Docker 설치·엔진·Compose | `docker --version`, `docker info`, `docker compose version` |
| 게이트웨이 코드 폴더 | 저장한 경로 → `N2SF_REPO` → 앱 위치의 상위 폴더 → `C:\n2sf\gateway_project` 등에서 `docker-compose.yml` 과 `scripts\hybrid_demo.sh` |
| Git Bash | git 설치 위치의 `bin\bash.exe`(PATH 의 WSL bash 는 쓰지 않는다) |
| Python 환경 | `.venv` 또는 PATH 의 Python 으로 `import lab.tools.provision` |
| 업무 단말 화면 빌드 | `frontend\dist\termui\index.html` |
| 구동 상태 | compose 프로젝트 `n2sf-hybrid` 컨테이너 건강, `GET 127.0.0.1:8087/sdpn/api/snapshot`, `127.0.0.1:8090` |

버튼은 모두 `scripts/hybrid_demo.sh <setup|up|scenario|down>` 을 Git Bash 로 돌린다. 관제 대시보드 창(원격 127.0.0.1)에는 앱 명령 권한을 주지 않는다.

## 빌드

Rust(stable, MSVC), Node.js 가 필요하다.

```bash
cd desktop/sdpn-console
npm install
npx tauri icon app-icon.svg   # 아이콘을 바꿨을 때만
npx tauri build
```

결과: `src-tauri/target/release/n2sf-hybrid-console.exe`(단독 실행 파일), `src-tauri/target/release/bundle/nsis/N2SF Hybrid Console_1.0.0_x64-setup.exe`(설치 파일).
