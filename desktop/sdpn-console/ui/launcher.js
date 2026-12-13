// CUSTODY N2SF 단일 통합 데스크톱 콘솔 — Swiss Editorial Light (Mockup B + 3-Pane + 내장 테스트 모드)
(() => {
  "use strict";
  const { invoke } = window.__TAURI__.core;
  const { listen } = window.__TAURI__.event;
  const $ = (id) => document.getElementById(id);
  const LIVE_ORIGIN = "http://127.0.0.1:8087";
  const LIVE_DASH_URL = `${LIVE_ORIGIN}/sdpn/?embedded=1`;
  const LIVE_TERM_URL = "http://127.0.0.1:8090/";

  const S = {
    report: null, running: null, auto: true, switched: false, upTried: false,
    dockerStarted: false, dockerWaitSince: 0, countdown: null, pollTimer: null,
    view: "env", subtab: "live", consoleLoaded: false, splitLoaded: false,
    testMode: false, testBase: "",
  };
  const ACTION_LABEL = { start_docker: "Docker Desktop 실행", setup: "환경 준비", up: "게이트웨이 구동", choose_repo: "폴더 입력" };

  function activeOrigin() { return S.testMode && S.testBase ? S.testBase : LIVE_ORIGIN; }
  function activeDashUrl() { return S.testMode && S.testBase ? `${S.testBase}/sdpn/?embedded=1&testmode=1` : LIVE_DASH_URL; }
  function activeTermUrl() { return S.testMode && S.testBase ? `${S.testBase}/termui/` : LIVE_TERM_URL; }
  function isReady() { return S.testMode || Boolean(S.report && S.report.stack_ready); }

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }

  function banner(text, tone = "info", opts = {}) {
    const cancellable = typeof opts === "boolean" ? opts : Boolean(opts.cancellable);
    const showTestCta = typeof opts === "object" && Boolean(opts.showTestCta);
    $("banner").className = `banner ${tone}`;
    $("bannerText").textContent = text;
    $("cancelAuto").hidden = !cancellable;
    $("bannerTestBtn").hidden = S.testMode || !showTestCta;
  }

  function log(line) {
    const pre = $("log");
    const lines = (pre.textContent ? pre.textContent.split("\n") : []).concat(String(line).split("\n"));
    pre.textContent = lines.slice(-800).join("\n");
    pre.scrollTop = pre.scrollHeight;
  }

  function switchView(view, subtab) {
    S.view = view;
    if (subtab) S.subtab = subtab;
    document.querySelectorAll(".mtab").forEach((b) => {
      const match = b.dataset.view === view && (!b.dataset.subtab || b.dataset.subtab === S.subtab);
      b.classList.toggle("active", match);
    });
    $("viewEnv").classList.toggle("hidden", view !== "env");
    $("viewConsole").classList.toggle("hidden", view !== "console");
    $("viewSplit").classList.toggle("hidden", view !== "split");
    if (view === "console") {
      const frame = $("consoleFrame");
      if (!S.consoleLoaded) {
        frame.src = `${activeDashUrl()}#${S.subtab}`;
        S.consoleLoaded = true;
      } else if (frame.contentWindow) {
        frame.contentWindow.postMessage({ type: "n2sf-switch-tab", tab: S.subtab }, activeOrigin());
      }
    }
    if (view === "split" && !S.splitLoaded) {
      $("termFrame").src = activeTermUrl();
      $("splitDashFrame").src = `${activeDashUrl()}&workbench=1#live`;
      S.splitLoaded = true;
      startScenarioSync();
    }
    if (view === "split") syncScenarioSteps();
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
    const ready = isReady();
    if (r) {
      const env = r.checks.filter((c) => c.group === "env");
      const stack = r.checks.filter((c) => c.group === "stack");
      renderList("envList", env);
      renderList("stackList", stack);
      const envBad = env.filter((c) => !c.ok).length;
      $("envBadge").className = `status-tag ${envBad ? "bad" : "ok"}`;
      $("envBadge").textContent = envBad ? `${envBad}개 필요` : "모두 정상";
      $("stackBadge").className = `status-tag ${S.testMode ? "warn" : r.stack_ready ? "ok" : "warn"}`;
      $("stackBadge").textContent = S.testMode ? "테스트 모드" : r.stack_ready ? "구동 중" : "구동 안 됨";
      if (r.repo && document.activeElement !== $("repoInput")) $("repoInput").value = r.repo;
    }

    $("stackDot").className = `sdot ${S.testMode ? "sdot-amber" : ready ? "sdot-green" : "sdot-muted"}`;
    $("stackPill").textContent = S.testMode ? "테스트 모드" : ready ? "연결됨" : "대기 중";

    const tBtn = $("toggleTestMode");
    tBtn.classList.toggle("active", S.testMode);
    tBtn.textContent = S.testMode ? "테스트 모드 종료" : "테스트 모드";
    const envTBtn = $("enterTestMode");
    if (envTBtn) {
      envTBtn.classList.toggle("active", S.testMode);
      envTBtn.textContent = S.testMode ? "테스트 모드 종료 (실제 환경 복귀)" : "테스트 모드 시작 (Docker 없이 실행)";
    }
    $("scSteps").classList.toggle("clickable", S.testMode);

    const busy = !!S.running;
    document.querySelectorAll("[data-task]").forEach((b) => {
      const t = b.dataset.task;
      if (t === "scenario") {
        b.disabled = busy || !ready;
      } else {
        b.disabled = busy || S.testMode || !r || (t !== "setup" && !r.engine_ready) || (t === "down" && !r.stack_ready);
      }
    });
    for (const id of ["tabLive", "tabGw", "tabEval", "tabSplit", "enterConsole", "enterSplit"]) {
      const n = $(id);
      if (n) n.disabled = !ready;
    }
    $("taskBadge").className = `status-tag ${busy ? "warn" : ""}`;
    $("taskBadge").textContent = busy ? `${S.running} 진행 중` : "대기";
  }

  async function enterTestMode(targetView = "console", targetSubtab = "live") {
    try {
      S.auto = false;
      clearTimeout(S.countdown); S.countdown = null;
      clearTimeout(S.pollTimer); S.pollTimer = null;
      const info = await invoke("start_test_mode");
      S.testMode = true;
      S.testBase = info.base_url;
      S.consoleLoaded = false;
      S.splitLoaded = false;
      log(`[테스트 모드] 내장 루프백 엔진 시작 (${S.testBase}) — Docker·컨테이너 없이 ML·NetFlow·n2sf_guard·OIDC 시연 가능`);
      banner(`테스트 모드 실행 중 (${S.testBase}) — Docker 없이 내장 ML·NetFlow·n2sf_guard·OIDC 엔진으로 동작합니다.`, "warn");
      render();
      switchView(targetView, targetSubtab);
    } catch (e) {
      banner(`테스트 모드 시작 실패: ${e}`, "bad");
    }
  }

  async function exitTestMode() {
    try { await invoke("stop_test_mode"); } catch (_) {}
    S.testMode = false;
    S.testBase = "";
    S.consoleLoaded = false;
    S.splitLoaded = false;
    S.switched = false;
    S.auto = false;
    $("consoleFrame").src = "about:blank";
    $("splitDashFrame").src = "about:blank";
    $("termFrame").src = "about:blank";
    log("[테스트 모드] 종료 — 실제 환경 점검 모드로 복귀합니다.");
    switchView("env");
    render();
    refresh();
  }

  async function refresh() {
    if (S.testMode) { render(); return; }
    try {
      S.report = await invoke("check_env");
    } catch (e) {
      banner(`점검 실패: ${e}`, "bad", { showTestCta: true });
      return;
    }
    render();
    const bad = S.report.checks.filter((c) => !c.ok && c.id !== "termui").map((c) => c.label);
    const summary = bad.length ? `점검: 필요 ${bad.join(", ")}` : "점검: 모두 정상";
    if (summary !== S.lastSummary) { S.lastSummary = summary; log(summary); }
    autoFlow();
  }

  function schedule(ms) { clearTimeout(S.pollTimer); S.pollTimer = setTimeout(refresh, ms); }

  function countdown(text, fn) {
    if (S.countdown || S.testMode) return;
    let left = 5;
    const tick = () => {
      if (!S.auto || S.testMode) { S.countdown = null; return; }
      if (left <= 0) { S.countdown = null; fn(); return; }
      banner(`${text} — ${left}초 뒤 시작`, "info", { cancellable: true, showTestCta: true });
      left -= 1;
      S.countdown = setTimeout(tick, 1000);
    };
    tick();
  }

  function autoFlow() {
    if (S.testMode) return;
    const r = S.report;
    if (!r || S.running || r.busy) return;
    if (r.stack_ready) {
      banner("게이트웨이가 정상 구동 중입니다.", "ok");
      if (!S.switched) { S.switched = true; switchView("console", "live"); }
      return;
    }
    const missing = r.checks.filter((c) => c.group === "env" && !c.ok && c.id !== "engine");
    if (missing.length) {
      banner(
        `환경 구성이 부족합니다(${missing.map((c) => c.label).join(", ")}). Docker 없이 확인하려면 '테스트 모드'를 실행하세요.`,
        "bad",
        { showTestCta: true }
      );
      return;
    }
    if (!S.auto) { banner("자동 구동을 멈췄습니다. 직접 구동하거나 '테스트 모드'로 바로 실행하세요.", "warn", { showTestCta: true }); return; }
    if (!r.engine_ready) {
      const dd = r.checks.find((c) => c.id === "engine");
      if (!S.dockerStarted && dd && dd.action === "start_docker") {
        countdown("환경이 갖춰져 있습니다. Docker Desktop 을 실행합니다", () => doAction("start_docker"));
      } else {
        const waited = S.dockerWaitSince ? Math.round((Date.now() - S.dockerWaitSince) / 1000) : 0;
        banner(`Docker 엔진 기동 대기 중… ${waited}초`, "warn", { cancellable: true, showTestCta: true });
        schedule(5000);
      }
      return;
    }
    if (!S.upTried) {
      countdown("환경이 갖춰져 있습니다. 게이트웨이를 구동합니다(처음에는 5~10분)", () => { S.upTried = true; runTask("up", "자동"); });
    } else {
      banner("게이트웨이 구동이 끝나지 않았습니다. 작업 기록을 확인하거나 '테스트 모드'로 시연하세요.", "bad", { showTestCta: true });
    }
  }

  async function runTask(task, source = "버튼") {
    if (S.running) return;
    if (S.testMode && task === "scenario") {
      try {
        log(`[테스트 모드 · ${source}] 7단계 시연 시나리오 시작`);
        await invoke("run_test_scenario");
        S.running = "scenario";
        if (S.view === "env") switchView("console", "live");
        banner("테스트 모드: 7단계 공격·방어 시연 시나리오 실행 중…", "warn");
        render();
      } catch (e) { banner(`시나리오 시작 못 함: ${e}`, "bad"); }
      return;
    }
    try {
      log(`[${source}] ${task} 시작`);
      await invoke("run_task", { task });
      S.running = task;
      if (task === "scenario" && isReady() && S.view === "env") switchView("console", "live");
      banner(task === "scenario" ? "7단계 시연 시나리오 실행 중…" : `${task} 진행 중…`, "info");
      render();
    } catch (e) { banner(`시작 못 함: ${e}`, "bad"); }
  }

  async function doAction(action) {
    if (action === "start_docker") {
      try {
        await invoke("start_docker");
        S.dockerStarted = true; S.dockerWaitSince = Date.now();
        log("Docker Desktop 을 실행했습니다.");
        banner("Docker 엔진 기동 대기 중…", "warn", { cancellable: true, showTestCta: true });
        schedule(5000);
      } catch (e) { banner(`Docker Desktop 실행 실패: ${e}`, "bad", { showTestCta: true }); }
    } else if (action === "choose_repo") { $("repoInput").focus(); $("repoInput").select(); }
    else runTask(action, "안내 버튼");
  }

  listen("task-log", (e) => log(e.payload));
  listen("task-done", (e) => {
    const { task, code, test_mode: isTm } = e.payload;
    S.running = null;
    log(`— ${task} 끝(종료 코드 ${code})`);
    if (code !== 0) banner(`${task} 실패(종료 코드 ${code}). 작업 기록을 확인하세요.`, "bad", { showTestCta: true });
    else if (task === "down") {
      S.switched = false; S.consoleLoaded = false; S.splitLoaded = false; S.auto = false;
      $("consoleFrame").src = "about:blank";
      switchView("env");
      banner("게이트웨이를 내렸습니다.", "warn", { showTestCta: true });
    } else if (task === "scenario") {
      banner(
        isTm
          ? "테스트 모드 7단계 시나리오 완료 — 하단 'n2sf_guard · OIDC 2인 승인' 탭에서 관리자 A 요청 → 관리자 B 승인을 시연하세요."
          : "7단계 시연 시나리오 완료 — 하단 'n2sf_guard · OIDC 2인 승인' 탭에서 격리를 해제할 수 있습니다.",
        "ok"
      );
      syncScenarioSteps();
    } else banner(`${task} 완료`, "ok");
    if (S.testMode) render();
    else refresh();
  });

  document.querySelectorAll(".mtab").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view, b.dataset.subtab)));
  $("enterConsole").addEventListener("click", () => switchView("console", "live"));
  $("enterSplit").addEventListener("click", () => switchView("split"));
  $("reloadTerm").addEventListener("click", () => { $("termFrame").src = activeTermUrl(); });
  $("reloadSplitDash").addEventListener("click", () => { $("splitDashFrame").src = `${activeDashUrl()}&workbench=1#live`; });

  $("toggleTestMode").addEventListener("click", () => {
    if (S.testMode) exitTestMode();
    else enterTestMode("console", "live");
  });
  $("enterTestMode").addEventListener("click", () => {
    if (S.testMode) exitTestMode();
    else enterTestMode("console", "live");
  });
  $("bannerTestBtn").addEventListener("click", () => enterTestMode("console", "live"));

  // 분할 시연 좌측 패널: 시나리오 러너 ↔ 업무 단말 전환 + 실시간 단계 동기화 + 테스트 모드 단계 개별 클릭
  function setLeftMode(mode) {
    $("swScenario").classList.toggle("active", mode === "scenario");
    $("swTerm").classList.toggle("active", mode === "term");
    $("leftScenarioPane").classList.toggle("hidden", mode !== "scenario");
    $("termFrame").classList.toggle("hidden", mode !== "term");
  }
  $("swScenario").addEventListener("click", () => setLeftMode("scenario"));
  $("swTerm").addEventListener("click", () => setLeftMode("term"));
  $("openTermDirect").addEventListener("click", () => setLeftMode("term"));

  $("scSteps").addEventListener("click", async (ev) => {
    if (!S.testMode) return;
    const li = ev.target.closest("li[data-sc]");
    if (!li) return;
    const step = li.dataset.sc;
    try {
      await invoke("run_test_step", { step });
      log(`[테스트 모드] 개별 단계 실행: ${step}`);
      syncScenarioSteps();
    } catch (e) {
      banner(`단계 실행 실패: ${e}`, "bad");
    }
  });

  let scTimer = null;
  async function syncScenarioSteps() {
    if (S.view !== "split" || !isReady()) return;
    try {
      const r = await fetch(`${activeOrigin()}/sdpn/api/snapshot?since=999999999`, { cache: "no-store" });
      if (!r.ok) return;
      const s = await r.json();
      const ds = s.decisions || [];
      const has = (fn) => ds.some(fn);
      const qNow = ((s.governance || {}).quarantined || []).length > 0;
      const hadQ = has((d) => (d.codes || []).includes("S-QRN") || d.decision === "QUARANTINE");
      const states = {
        ext: has((d) => d.route === "ext-ai" && d.action === "PASS") ? "done" : "",
        sint: has((d) => (d.codes || []).includes("S-INT")) ? "done" : "",
        rthr: has((d) => (d.codes || []).includes("R-THR")) ? "fail" : "",
        rst: has((d) => (d.codes || []).includes("S-RST") || d.decision === "RESTRICT_INT") ? "warn" : "",
        brsk: ds.filter((d) => (d.codes || []).includes("B-RSK")).length >= 2 ? "fail" : "",
        qrn: hadQ ? "fail" : "",
        rel: (hadQ && !qNow) ? "done" : "",
      };
      document.querySelectorAll("#scSteps li").forEach((li) => {
        li.className = states[li.dataset.sc] || "";
      });
    } catch (_) {}
  }
  function startScenarioSync() {
    if (scTimer) return;
    syncScenarioSteps();
    scTimer = setInterval(syncScenarioSteps, 1200);
  }

  $("recheck").addEventListener("click", () => {
    if (S.testMode) { exitTestMode(); return; }
    S.auto = true;
    refresh();
  });
  $("cancelAuto").addEventListener("click", () => {
    S.auto = false; clearTimeout(S.countdown); S.countdown = null; clearTimeout(S.pollTimer);
    banner("자동 구동을 멈췄습니다. Docker 없이 바로 확인하려면 '테스트 모드'를 누르세요.", "warn", { showTestCta: true });
  });
  $("saveRepo").addEventListener("click", async () => {
    try {
      const saved = await invoke("set_repo", { path: $("repoInput").value });
      log(`코드 폴더 저장: ${saved}`); S.auto = true; refresh();
    } catch (e) { banner(`폴더 저장 실패: ${e}`, "bad", { showTestCta: true }); }
  });
  document.querySelectorAll("[data-task]").forEach((b) => b.addEventListener("click", () => {
    if (b.dataset.task === "down" && !window.confirm("게이트웨이 컨테이너를 모두 내릴까요?")) return;
    runTask(b.dataset.task, "버튼");
  }));
  invoke("login_hint").then((p) => {
    if (p) $("loginHint").textContent = `업무 단말 로그인: lab-user / 비밀번호: ${p} (N2SF_KC_PW_LAB_USER)`;
  }).catch(() => {});

  // 일체형 스위스 라이트 타이틀바 창 제어
  function setMaxIcon(isMax) {
    document.body.classList.toggle("maximized", Boolean(isMax));
    const svg = $("winMaxIcon");
    if (!svg) return;
    svg.innerHTML = isMax
      ? '<path d="M3.5 2h6.5v6.5M2 3.8h6.2v6.2H2z" fill="none" stroke="currentColor" stroke-width="1.2"/>'
      : '<rect x="2" y="2" width="8" height="8" rx="1" fill="none" stroke="currentColor" stroke-width="1.2"/>';
  }
  async function syncMaximized() { try { setMaxIcon(await invoke("win_is_maximized")); } catch (_) {} }
  $("winMin").addEventListener("click", () => invoke("win_minimize").catch(() => {}));
  $("winMax").addEventListener("click", async () => { try { setMaxIcon(await invoke("win_toggle_maximize")); } catch (_) {} });
  $("winClose").addEventListener("click", () => invoke("win_close").catch(() => {}));
  $("titlebar").addEventListener("dblclick", async (ev) => {
    if (ev.target.closest("button, input, a, .mode-tabs, .win-controls")) return;
    try { setMaxIcon(await invoke("win_toggle_maximize")); } catch (_) {}
  });
  window.addEventListener("resize", () => syncMaximized());
  syncMaximized();

  refresh();
})();
