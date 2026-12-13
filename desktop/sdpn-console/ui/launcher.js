// 단일 통합 데스크톱 콘솔(환경 점검 + 게이트웨이/SDPN 통합 대시보드 + 업무 단말 분할 시연).
(() => {
  "use strict";
  const { invoke } = window.__TAURI__.core;
  const { listen } = window.__TAURI__.event;
  const $ = (id) => document.getElementById(id);
  const DASH_URL = "http://127.0.0.1:8087/sdpn/";
  const TERM_URL = "http://127.0.0.1:8090/";

  const S = {
    report: null, running: null, auto: true, switched: false, upTried: false,
    dockerStarted: false, dockerWaitSince: 0, countdown: null, pollTimer: null,
    view: "env", consoleLoaded: false, splitLoaded: false,
  };
  const ACTION_LABEL = { start_docker: "Docker Desktop 실행", setup: "환경 준비", up: "게이트웨이 구동", choose_repo: "폴더 입력" };

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }

  function banner(text, tone = "info", cancellable = false) {
    $("banner").className = `banner ${tone}`;
    $("bannerText").textContent = text;
    $("cancelAuto").hidden = !cancellable;
  }

  function log(line) {
    const pre = $("log");
    const lines = (pre.textContent ? pre.textContent.split("\n") : []).concat(String(line).split("\n"));
    pre.textContent = lines.slice(-800).join("\n");
    pre.scrollTop = pre.scrollHeight;
  }

  function switchView(view) {
    S.view = view;
    document.querySelectorAll(".mtab").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
    $("viewEnv").classList.toggle("hidden", view !== "env");
    $("viewConsole").classList.toggle("hidden", view !== "console");
    $("viewSplit").classList.toggle("hidden", view !== "split");
    if (view === "console" && !S.consoleLoaded) {
      $("consoleFrame").src = DASH_URL;
      S.consoleLoaded = true;
    }
    if (view === "split" && !S.splitLoaded) {
      $("termFrame").src = TERM_URL;
      $("splitDashFrame").src = DASH_URL + "#live";
      S.splitLoaded = true;
    }
  }

  function renderList(target, checks) {
    const ul = $(target);
    ul.replaceChildren();
    for (const c of checks) {
      const li = el("li", c.ok ? "ok" : "bad");
      li.append(el("span", "dot"), el("span", "label", c.label), el("span", "state", c.ok ? "정상" : "필요"));
      li.append(el("span", "detail", c.detail || ""));
      if (!c.ok) {
        const fix = el("div", "fix", c.fix || "");
        if (c.action) {
          const b = el("button", "btn small", ACTION_LABEL[c.action] || c.action);
          b.type = "button";
          b.addEventListener("click", () => doAction(c.action));
          fix.append(b);
        }
        li.append(fix);
      }
      ul.append(li);
    }
  }

  function render() {
    const r = S.report;
    if (!r) return;
    const env = r.checks.filter((c) => c.group === "env");
    const stack = r.checks.filter((c) => c.group === "stack");
    renderList("envList", env);
    renderList("stackList", stack);
    const envBad = env.filter((c) => !c.ok).length;
    $("envBadge").className = `chip ${envBad ? "bad" : "ok"}`;
    $("envBadge").textContent = envBad ? `${envBad}개 필요` : "모두 정상";
    $("stackBadge").className = `chip ${r.stack_ready ? "ok" : "warn"}`;
    $("stackBadge").textContent = r.stack_ready ? "구동 중" : "구동 안 됨";
    $("stackPill").className = `chip ${r.stack_ready ? "ok" : "warn"}`;
    $("stackPill").textContent = r.stack_ready ? "GATEWAY READY" : "OFFLINE";
    if (r.repo && document.activeElement !== $("repoInput")) $("repoInput").value = r.repo;

    const busy = !!S.running;
    document.querySelectorAll("[data-task]").forEach((b) => {
      const t = b.dataset.task;
      b.disabled = busy || (t !== "setup" && !r.engine_ready) || ((t === "scenario" || t === "down") && !r.stack_ready);
    });
    $("tabConsole").disabled = !r.stack_ready;
    $("tabSplit").disabled = !r.stack_ready;
    $("enterConsole").disabled = !r.stack_ready;
    $("enterSplit").disabled = !r.stack_ready;
    $("taskBadge").className = `chip ${busy ? "warn" : ""}`;
    $("taskBadge").textContent = busy ? `${S.running} 진행 중` : "대기";
  }

  async function refresh() {
    try {
      S.report = await invoke("check_env");
    } catch (e) {
      banner(`점검 실패: ${e}`, "bad");
      return;
    }
    render();
    const bad = S.report.checks.filter((c) => !c.ok && c.id !== "termui").map((c) => c.label);
    const summary = bad.length ? `점검: 필요 ${bad.join(", ")}` : "점검: 모두 정상";
    if (summary !== S.lastSummary) { S.lastSummary = summary; log(summary); }
    autoFlow();
  }

  function schedule(ms) {
    clearTimeout(S.pollTimer);
    S.pollTimer = setTimeout(refresh, ms);
  }

  function countdown(text, fn) {
    if (S.countdown) return;
    let left = 5;
    const tick = () => {
      if (!S.auto) { S.countdown = null; return; }
      if (left <= 0) { S.countdown = null; fn(); return; }
      banner(`${text} — ${left}초 뒤 시작`, "info", true);
      left -= 1;
      S.countdown = setTimeout(tick, 1000);
    };
    tick();
  }

  function autoFlow() {
    const r = S.report;
    if (!r || S.running || r.busy) return;
    if (r.stack_ready) {
      banner("모든 점검 통과 — 단일 통합 관제 콘솔이 준비되었습니다. 상단 탭으로 환경·통합관제·분할시연을 바로 전환할 수 있습니다.", "ok");
      if (!S.switched) {
        S.switched = true;
        switchView("console");
      }
      return;
    }
    const missing = r.checks.filter((c) => c.group === "env" && !c.ok && c.id !== "engine");
    if (missing.length) {
      banner(`환경 구성이 부족합니다(${missing.map((c) => c.label).join(", ")}). 안내를 따른 뒤 '다시 점검'을 누르세요.`, "bad");
      return;
    }
    if (!S.auto) {
      banner("자동 구동을 멈췄습니다. 아래 버튼으로 직접 진행하세요.", "warn");
      return;
    }
    if (!r.engine_ready) {
      const dd = r.checks.find((c) => c.id === "engine");
      if (!S.dockerStarted && dd && dd.action === "start_docker") {
        countdown("환경이 갖춰져 있습니다. Docker Desktop 을 실행합니다", () => doAction("start_docker"));
      } else {
        const waited = S.dockerWaitSince ? Math.round((Date.now() - S.dockerWaitSince) / 1000) : 0;
        banner(`Docker 엔진이 켜지기를 기다리는 중… ${waited}초`, "warn", true);
        schedule(5000);
      }
      return;
    }
    if (!S.upTried) {
      countdown("환경이 갖춰져 있습니다. 게이트웨이를 구동합니다(처음에는 5~10분)", () => { S.upTried = true; runTask("up", "자동"); });
    } else {
      banner("게이트웨이 구동이 끝나지 않았습니다. 작업 기록을 확인하고 '게이트웨이 구동'을 다시 누르세요.", "bad");
    }
  }

  async function runTask(task, source = "버튼") {
    if (S.running) return;
    try {
      log(`[${source}] ${task} 시작`);
      await invoke("run_task", { task });
      S.running = task;
      if (task === "scenario" && S.report && S.report.stack_ready && S.view === "env") {
        switchView("console");
      }
      banner(task === "scenario" ? "7단계 시연 시나리오 실행 중 — 실시간 토폴로지와 ML 계산 패널을 확인하세요!" : `${task} 진행 중…`, "info");
      render();
    } catch (e) {
      banner(`시작 못 함: ${e}`, "bad");
    }
  }

  async function doAction(action) {
    if (action === "start_docker") {
      try {
        await invoke("start_docker");
        S.dockerStarted = true;
        S.dockerWaitSince = Date.now();
        log("Docker Desktop 을 실행했습니다. 엔진이 켜질 때까지 기다립니다.");
        banner("Docker 엔진이 켜지기를 기다리는 중…", "warn", true);
        schedule(5000);
      } catch (e) {
        banner(`Docker Desktop 실행 실패: ${e}`, "bad");
      }
    } else if (action === "choose_repo") {
      $("repoInput").focus();
      $("repoInput").select();
    } else {
      runTask(action, "안내 버튼");
    }
  }

  listen("task-log", (e) => log(e.payload));
  listen("task-done", (e) => {
    const { task, code } = e.payload;
    S.running = null;
    log(`— ${task} 끝(종료 코드 ${code})`);
    if (code !== 0) banner(`${task} 실패(종료 코드 ${code}). 작업 기록의 마지막 줄을 확인하세요.`, "bad");
    else if (task === "down") {
      S.switched = false; S.consoleLoaded = false; S.splitLoaded = false; S.auto = false;
      $("consoleFrame").src = "about:blank";
      switchView("env");
      banner("게이트웨이를 내렸습니다.", "warn");
    } else if (task === "scenario") {
      banner("7단계 시연 시나리오 완료! 통합 관제 콘솔 04 카드에서 OIDC 관리자 A/B 2인 승인으로 격리를 해제해 보세요.", "ok");
    } else {
      banner(`${task} 완료`, "ok");
    }
    refresh();
  });

  document.querySelectorAll(".mtab").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
  $("enterConsole").addEventListener("click", () => switchView("console"));
  $("enterSplit").addEventListener("click", () => switchView("split"));
  $("reloadTerm").addEventListener("click", () => { $("termFrame").src = TERM_URL; });
  $("reloadSplitDash").addEventListener("click", () => { $("splitDashFrame").src = DASH_URL + "#live"; });

  $("recheck").addEventListener("click", () => { S.auto = true; refresh(); });
  $("cancelAuto").addEventListener("click", () => {
    S.auto = false;
    clearTimeout(S.countdown); S.countdown = null;
    clearTimeout(S.pollTimer);
    banner("자동 구동을 멈췄습니다. 직접 진행하세요.", "warn");
  });
  $("saveRepo").addEventListener("click", async () => {
    try {
      const saved = await invoke("set_repo", { path: $("repoInput").value });
      log(`게이트웨이 코드 폴더 저장: ${saved}`);
      S.auto = true;
      refresh();
    } catch (e) {
      banner(`폴더 저장 실패: ${e}`, "bad");
    }
  });
  document.querySelectorAll("[data-task]").forEach((b) => b.addEventListener("click", () => {
    if (b.dataset.task === "down" && !window.confirm("게이트웨이 컨테이너를 모두 내릴까요?")) return;
    runTask(b.dataset.task, "버튼");
  }));
  invoke("login_hint").then((p) => {
    if (p) $("loginHint").textContent = `업무 단말 로그인: lab-user / 비밀번호 파일: ${p} (N2SF_KC_PW_LAB_USER)`;
  }).catch(() => {});

  // 일체형 커스텀 타이틀바 창 제어(최소화·최대화/복원·닫기·더블클릭 최대화)
  function setMaxIcon(isMax) {
    document.body.classList.toggle("maximized", Boolean(isMax));
    const svg = $("winMaxIcon");
    if (!svg) return;
    svg.innerHTML = isMax
      ? '<path d="M3.5 2h6.5v6.5M2 3.8h6.2v6.2H2z" fill="none" stroke="currentColor" stroke-width="1.2"/>'
      : '<rect x="2" y="2" width="8" height="8" rx="1" fill="none" stroke="currentColor" stroke-width="1.25"/>';
  }
  async function syncMaximized() {
    try { setMaxIcon(await invoke("win_is_maximized")); } catch (_) {}
  }
  $("winMin").addEventListener("click", () => invoke("win_minimize").catch(() => {}));
  $("winMax").addEventListener("click", async () => {
    try { setMaxIcon(await invoke("win_toggle_maximize")); } catch (_) {}
  });
  $("winClose").addEventListener("click", () => invoke("win_close").catch(() => {}));
  $("titlebar").addEventListener("dblclick", async (ev) => {
    if (ev.target.closest("button, input, a, .mode-tabs, .win-controls")) return;
    try { setMaxIcon(await invoke("win_toggle_maximize")); } catch (_) {}
  });
  window.addEventListener("resize", () => syncMaximized());
  syncMaximized();

  refresh();
})();
