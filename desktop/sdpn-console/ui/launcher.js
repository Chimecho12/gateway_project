// CUSTODY N2SF 단일 통합 데스크톱 콘솔 — Swiss Editorial Light (Mockup B + 3-Pane + 내장 테스트 모드)
(() => {
  "use strict";
  const { invoke } = window.__TAURI__.core;
  const { listen } = window.__TAURI__.event;
  const $ = (id) => document.getElementById(id);
  const LIVE_ORIGIN = "http://127.0.0.1:8087";
  const VM_ORIGIN = "http://192.168.60.10:8087";
  const LIVE_TERM_URL = "http://127.0.0.1:8090/?panel=1";

  const S = {
    report: null, running: null, auto: true, switched: false, upTried: false,
    dockerStarted: false, dockerWaitSince: 0, countdown: null, pollTimer: null,
    view: "env", subtab: "live", consoleLoaded: false, splitLoaded: false,
    testMode: false, testBase: "", vm: false, checking: false,
  };
  const ACTION_LABEL = { start_docker: "Docker Desktop 실행", setup: "환경 준비", up: "게이트웨이 시작", choose_repo: "폴더 입력" };

  function activeOrigin() { return S.vm ? VM_ORIGIN : S.testMode && S.testBase ? S.testBase : LIVE_ORIGIN; }
  function activeDashUrl() { return `${activeOrigin()}/sdpn/?embedded=1&shell=1${S.testMode ? "&testmode=1" : ""}`; }
  function activeTermUrl() { return S.testMode && S.testBase ? `${S.testBase}/termui/` : LIVE_TERM_URL; }
  function isReady() { return S.testMode || Boolean(S.report && S.report.stack_ready); }
  const vmPanel = window.createVmPanel(invoke, $);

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
    $("bannerTestBtn").hidden = S.vm || S.testMode || !showTestCta;
  }

  function log(line) {
    const pre = $("log");
    const lines = (pre.textContent ? pre.textContent.split("\n") : []).concat(String(line).split("\n"));
    pre.textContent = lines.slice(-800).join("\n");
    pre.scrollTop = pre.scrollHeight;
  }

  const folded = { split: true };
  function sizeRail() {
    const fold = Boolean(folded[S.view]);
    document.body.classList.toggle("rail-folded", fold);
    const btn = $("toggleRail");
    btn.title = fold ? "메뉴 펼치기" : "메뉴 접기";
    btn.setAttribute("aria-label", btn.title);
    btn.setAttribute("aria-expanded", String(!fold));
  }
  $("toggleRail").addEventListener("click", () => {
    folded[S.view] = !folded[S.view];
    sizeRail();
  });

  function syncDashboardTab() {
    if (!S.consoleLoaded || S.view !== "console") return;
    $("consoleFrame").contentWindow?.postMessage({ type: "n2sf-switch-tab", tab: S.subtab }, activeOrigin());
  }
  // On a slow connection the user may select another page before the frame can listen.
  $("consoleFrame").addEventListener("load", syncDashboardTab);

  function switchView(view, subtab) {
    S.view = view;
    sizeRail();
    if (subtab) S.subtab = subtab;
    document.querySelectorAll(".mtab").forEach((b) => {
      const match = b.dataset.view === view && (!b.dataset.subtab || b.dataset.subtab === S.subtab);
      b.classList.toggle("active", match);
      if (match) {
        b.setAttribute("aria-current", "page");
        $("pageName").textContent = b.title;
      } else b.removeAttribute("aria-current");
    });
    $("viewEnv").classList.toggle("hidden", view !== "env");
    $("viewConsole").classList.toggle("hidden", view !== "console");
    $("viewSplit").classList.toggle("hidden", view !== "split");
    $("viewVm").classList.toggle("hidden", view !== "vm");
    if (S.vm) vmPanel.setSplit(view === "split");
    if (view === "vm") {
      // 실제 5-VM PC 에서는 로컬 Docker 게이트웨이를 자동으로 켜지 않는다(PC 부하가 gw VM 을 늦춘다: 보고 7-3)
      S.auto = false; clearTimeout(S.countdown); S.countdown = null;
      rememberMode("vm");
      vmInit();
    } else if (view === "console" || view === "split") rememberMode("local");
    if (view === "console") {
      const frame = $("consoleFrame");
      if (!S.consoleLoaded) {
        frame.src = `${activeDashUrl()}#${S.subtab}`;
        S.consoleLoaded = true;
      } else syncDashboardTab();
    }
    if (view === "split" && !S.splitLoaded) {
      if (!S.vm) $("termFrame").src = activeTermUrl();
      $("splitDashFrame").src = `${activeDashUrl()}&workbench=1#live`;
      S.splitLoaded = true;
      if (!S.vm) startScenarioSync();
    }
    if (view === "split" && !S.vm) syncScenarioSteps();
  }

  function renderList(target, checks) {
    const ul = $(target);
    ul.replaceChildren();
    for (const c of checks) {
      const li = el("li", c.ok ? "ok" : "bad");
      li.append(el("span", "dot"), el("span", "label", c.label), el("span", "state", c.ok ? "정상" : "확인 필요"));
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
      $("envBadge").textContent = envBad ? `${envBad}개 항목 확인 필요` : "모두 정상";
      $("stackBadge").className = `status-tag ${S.testMode ? "warn" : r.stack_ready ? "ok" : "warn"}`;
      $("stackBadge").textContent = S.testMode ? "테스트 모드" : r.stack_ready ? "실행 중" : "중지됨";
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
      envTBtn.textContent = S.testMode ? "테스트 모드 종료" : "테스트 모드 시작";
    }
    $("scSteps").classList.toggle("clickable", S.testMode);

    const busy = !!S.running;
    $("switchVm").disabled = busy || S.testMode;
    document.querySelectorAll("[data-task]").forEach((b) => {
      const t = b.dataset.task;
      if (t === "scenario") {
        b.disabled = busy || !ready;
      } else {
        b.disabled = busy || S.testMode || !r || (t !== "setup" && !r.engine_ready) || (t === "down" && !r.stack_ready);
      }
    });
    for (const id of ["tabLive", "tabTerms", "tabGw", "tabEval", "tabHealth", "tabSplit", "enterConsole", "enterSplit"]) {
      const n = $(id);
      if (n) n.disabled = !ready;
    }
    if (S.vm) {
      const term = r?.checks.some((c) => c.id === "termui" && c.ok);
      // 관제만 재연결될 때 단말 초안과 응답 이력은 그대로 둔다.
      vmPanel.setOnline(Boolean(term));
      $("vmTerminal").disabled = !term;
      renderList("vmSplitChecks", r?.checks || []);
      $("vmDashboard").disabled = !ready;
      $("stackPill").textContent = ready ? "VM 연결됨" : "VM 연결 대기";
    }
    $("taskBadge").className = `status-tag ${busy ? "warn" : ""}`;
    $("taskBadge").textContent = busy ? `${S.running} 진행 중` : "대기";
  }

  async function enterTestMode(targetView = "console", targetSubtab = "live") {
    rememberMode("local");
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
      banner(`테스트 모드에서는 게이트웨이와 네트워크 동작을 모의합니다.`, "warn");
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
    if (S.checking) return;
    S.checking = true;
    try {
      S.report = await invoke("check_env");
    } catch (e) {
      if (S.vm) { S.report = null; render(); schedule(5000); }
      banner(`점검 실패: ${e}`, "bad", { showTestCta: true });
      return;
    } finally {
      S.checking = false;
    }
    render();
    const bad = S.report.checks.filter((c) => !c.ok && (S.vm || c.id !== "termui")).map((c) => c.label);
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

  function rememberMode(m) { try { localStorage.setItem("n2sf.mode", m); } catch (_) {} }

  function autoFlow() {
    if (S.testMode) return;
    if (S.view === "vm") {
      if (S.vm) schedule(7000);
      return;
    }
    const r = S.report;
    if (!r || S.running || r.busy) return;
    if (S.vm) {
      const guard = r.checks.find((c) => c.id === "guard");
      const term = r.checks.find((c) => c.id === "termui");
      if (!r.stack_ready) {
        banner("VirtualBox 관제 연결 대기 중 · 관리망과 게이트웨이 상태를 확인하세요.", "warn");
        if (S.view === "console" || S.view === "split") {
          $("splitDashFrame").src = "about:blank";
          S.splitLoaded = false;
          $("consoleFrame").src = "about:blank";
          S.consoleLoaded = S.switched = false;
          switchView("env");
        }
      } else {
        banner(`VirtualBox · 192.168.60.10 · ${guard?.detail || "보고 대기"}${term?.ok ? "" : " · 업무 단말 연결 대기"}`,
          guard?.ok && term?.ok ? "ok" : "warn");
        if (!S.switched) { S.switched = true; switchView("split"); }
      }
      schedule(7000);
      return;
    }
    if (r.stack_ready) {
      banner("게이트웨이가 연결되었습니다.", "ok");
      if (!S.switched && S.view !== "vm") { S.switched = true; switchView("console", "live"); }
      return;
    }
    const missing = r.checks.filter((c) => c.group === "env" && !c.ok && c.id !== "engine");
    if (missing.length) {
      banner(
        `실행 환경을 확인해 주세요(${missing.map((c) => c.label).join(", ")}). Docker 없이 확인하려면 '테스트 모드'를 실행하세요.`,
        "bad",
        { showTestCta: true }
      );
      return;
    }
    if (!S.auto) { banner("자동 시작을 취소했습니다. 실행 환경에서 다시 시작할 수 있습니다.", "warn", { showTestCta: true }); return; }
    if (!r.engine_ready) {
      const dd = r.checks.find((c) => c.id === "engine");
      if (!S.dockerStarted && dd && dd.action === "start_docker") {
        countdown("환경이 갖춰져 있습니다. Docker Desktop 을 실행합니다", () => doAction("start_docker"));
      } else {
        const waited = S.dockerWaitSince ? Math.round((Date.now() - S.dockerWaitSince) / 1000) : 0;
        banner(`Docker 시작 대기 중 ${waited}초`, "warn", { cancellable: true, showTestCta: true });
        schedule(5000);
      }
      return;
    }
    if (!S.upTried) {
      countdown("환경이 갖춰져 있습니다. 게이트웨이를 구동합니다(처음에는 5~10분)", () => { S.upTried = true; runTask("up", "자동"); });
    } else {
      banner("게이트웨이를 시작하지 못했습니다. 작업 기록을 확인하거나 '테스트 모드'로 시연하세요.", "bad", { showTestCta: true });
    }
  }

  async function runTask(task, source = "버튼") {
    if (S.running) return;
    if (source !== "자동") rememberMode("local");
    if (S.testMode && task === "scenario") {
      try {
        log(`[테스트 모드 · ${source}] 7단계 시연 시나리오 시작`);
        await invoke("run_test_scenario");
        S.running = "scenario";
        if (S.view === "env") switchView("console", "live");
        banner("테스트 모드에서 시나리오를 실행하고 있습니다.", "warn");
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
        banner("Docker 시작 대기 중", "warn", { cancellable: true, showTestCta: true });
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
    if (code !== 0) banner(`${({ up: "게이트웨이 시작", down: "게이트웨이 중지", setup: "환경 준비", scenario: "시나리오 실행" })[task] || task}에 실패했습니다. 작업 기록에서 원인을 확인하세요. (종료 코드 ${code})`, "bad", { showTestCta: true });
    else if (task === "down") {
      S.switched = false; S.consoleLoaded = false; S.splitLoaded = false; S.auto = false;
      $("consoleFrame").src = "about:blank";
      switchView("env");
      banner("게이트웨이를 중지했습니다.", "warn", { showTestCta: true });
    } else if (task === "scenario") {
      banner(
        isTm
          ? "시나리오를 마쳤습니다. ‘격리 관리’에서 관리자 A가 해제를 요청하고 관리자 B가 승인하세요."
          : "시나리오를 마쳤습니다. 격리 해제는 ‘격리 관리’에서 요청하세요.",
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
        tres: has((d) => (d.codes || []).includes("T-RES")) ? "fail" : "",
        evi: has((d) => (d.codes || []).includes("D-EVI")) ? "fail" : "",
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
    if (b.dataset.task === "down" && !window.confirm("게이트웨이의 모든 컨테이너를 중지할까요?")) return;
    runTask(b.dataset.task, "버튼");
  }));
  $("vmTerminal").addEventListener("click", () => invoke("open_terminal_ui").catch((e) => banner(String(e), "bad")));
  $("vmDashboard").addEventListener("click", () => invoke("open_dashboard").catch((e) => banner(String(e), "bad")));
  $("switchVm").addEventListener("click", async () => {
    clearTimeout(S.countdown);
    clearTimeout(S.pollTimer);
    S.auto = false;
    try {
      if (VM.running || VM.active) throw new Error("진행 중인 단계와 기록을 마친 뒤 전환하세요.");
      if (S.vm) await vmPanel.setSplit(false);
      await invoke("vm_mode", { enabled: !S.vm });
      rememberMode("local");
      location.reload();
    } catch (e) {
      if (S.vm) vmPanel.setSplit(S.view === "split");
      banner(String(e), "bad");
      schedule(5000);
    }
  });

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

  // ---- 실환경(5-VM) 추적 · 녹화 · 재생 ---------------------------------------------------------
  // 단계 실행·관측·녹화는 Rust(live_vm)가 한다. 이 화면은 기록(live-rec)을 받아 tracker.js 로 그리기만 한다.
  const VM = { inited: false, steps: [], probe: null, active: false, file: "", running: null, stepState: {}, tracker: null, tick: null };

  function vmMsg(text, tone = "info") { banner(text, tone); log(`[실환경] ${text}`); }

  function vmInit() {
    if (VM.inited) { vmRenderSteps(); return; }
    VM.inited = true;
    VM.tracker = window.N2SFTracker.create($("trackerRoot"), {});
    invoke("live_steps").then((steps) => { VM.steps = steps || []; vmRenderSteps(); }).catch(() => {});
    invoke("live_status").then(async (st) => {
      if (st && st.active) {
        // 화면을 다시 연 경우: 진행 중인 녹화 파일을 읽어 실시간 버퍼를 채운다
        VM.tracker.beginLive();
        try {
          const rec = await invoke("rec_load", { name: st.file });
          for (const r of rec.records || []) { VM.tracker.pushLive(r); vmTrackStep(r); }
        } catch (_) {}
        VM.active = true; VM.file = st.file; VM.running = st.step || null;
      }
      vmRenderRec();
      vmRenderSteps();
    }).catch(() => {});
    vmLoadRecs();
    vmProbe();
  }

  async function vmProbe() {
    $("vmProbe").disabled = true;
    $("vmReady").className = "status-tag warn";
    $("vmReady").textContent = "점검 중";
    try {
      VM.probe = await invoke("live_probe");
    } catch (e) {
      VM.probe = { ready: false, checks: [{ ok: false, label: "점검 실패", detail: String(e), fix: "" }] };
    }
    $("vmProbe").disabled = false;
    const p = VM.probe;
    const ul = $("vmChecks");
    ul.replaceChildren();
    for (const c of p.checks || []) {
      const li = el("li", c.ok ? "ok" : "bad");
      const body = el("div");
      body.append(el("b", "", c.label), el("small", "", c.detail || ""));
      if (!c.ok && c.fix) body.append(el("div", "fix", c.fix));
      li.append(el("span", "dot"), body);
      ul.append(li);
    }
    for (const r of p.ssh || []) {
      if (r.ok) continue;
      const li = el("li", "bad");
      const body = el("div");
      body.append(el("b", "", `SSH ${r.vm}`), el("small", "", r.detail || ""));
      li.append(el("span", "dot"), body);
      ul.append(li);
    }
    $("vmReady").className = `status-tag ${p.ready ? "ok" : "bad"}`;
    $("vmReady").textContent = p.ready ? "실행 가능" : "준비 안 됨";
    log(`[실환경] 환경 점검: ${p.ready ? "실행 가능" : "준비 안 됨"} ${(p.checks || []).filter((c) => !c.ok).map((c) => c.label).join(", ")}`);
  }

  function vmTrackStep(r) {
    const d = r.data || {};
    if (r.kind === "session.start") { VM.stepState = {}; }
    else if (r.kind === "step.start") { VM.stepState[d.step] = "run"; VM.running = d.step; }
    else if (r.kind === "step.end") { VM.stepState[d.step] = d.cancelled ? "cancel" : d.ok ? "ok" : "fail"; VM.running = null; }
    else if (r.kind === "step.refused") VM.stepState[d.step] = "refused";
    else return false;
    return true;
  }

  function vmRenderSteps() {
    const box = $("vmSteps");
    box.replaceChildren();
    let group = "";
    for (const st of VM.steps) {
      if (st.group !== group) { group = st.group; box.append(el("div", "vm-group", group)); }
      const row = el("div", `vm-step ${VM.stepState[st.id] || ""}`);
      const info = el("div");
      const head = el("div");
      head.append(el("b", "", st.id), el("span", "", st.title));
      info.append(head, el("small", "", `예상 결과 · ${st.expect}`), el("code", "", st.cmds.map((c) => `n2sf ${c}`).join(" → ")));
      const b = el("button", "btn small", VM.running === st.id ? "실행 중" : "실행");
      b.type = "button";
      b.disabled = !!VM.running || S.testMode;
      if (S.testMode) b.title = "실제 VM 명령은 테스트 모드를 종료한 뒤 실행하세요.";
      b.addEventListener("click", () => vmRun(st));
      row.append(info, b);
      box.append(row);
    }
    $("vmCancel").hidden = !VM.running;
  }

  async function vmRun(st) {
    if (VM.running) return;
    if (st.confirm && !window.confirm(st.confirm)) return;
    if (VM.probe && !VM.probe.ready && !window.confirm("점검을 통과하지 못한 항목이 있습니다. 실패해도 결과가 기록됩니다. 계속할까요?")) return;
    try {
      if (!VM.active) VM.tracker.beginLive();
      await invoke("live_run_step", { id: st.id });
      VM.running = st.id;
      VM.stepState[st.id] = "run";
      vmRenderSteps();
      if (VM.tracker.mode() !== "live") VM.tracker.backToLive();
    } catch (e) {
      vmMsg(`${st.id} 실행 못 함: ${e}`, "bad");
      VM.stepState[st.id] = "refused";
      vmRenderSteps();
    }
  }

  function vmRenderRec() {
    $("vmRecBadge").className = `status-tag ${VM.active ? "bad" : ""}`;
    $("vmRecBadge").textContent = VM.active ? "기록 중" : "꺼짐";
    $("vmRecToggle").textContent = VM.active ? "기록 종료" : "기록 시작";
    $("vmRecToggle").className = `btn small ${VM.active ? "danger" : "primary"}`;
    const t = VM.tick;
    $("vmRecInfo").textContent = VM.active
      ? `${VM.file} · control 관측 ${t ? `${t.polls}회 · 마지막 ${t.rtt_ms} ms · 이벤트 번호 ${t.last_seq} · ${t.link_up ? "연결됨" : "연결 안 됨"}${t.hot ? " · 빠른 관측" : ""}` : "시작 중"}`
      : "";
  }

  async function vmRecToggle() {
    $("vmRecToggle").disabled = true;
    try {
      if (VM.active) {
        const r = await invoke("live_stop");
        vmMsg(`기록을 저장했습니다 · ${r.file} (${r.records}줄)`, "ok");
      } else {
        VM.tracker.beginLive();
        await invoke("live_start", { label: $("vmLabel").value || "vm", probe: VM.probe });
        if (VM.tracker.mode() !== "live") VM.tracker.backToLive();
      }
    } catch (e) {
      vmMsg(`기록 ${VM.active ? "마치기" : "시작"} 실패: ${e}`, "bad");
    }
    $("vmRecToggle").disabled = false;
    vmLoadRecs();
  }

  async function vmLoadRecs() {
    let res;
    try { res = await invoke("rec_list"); } catch (e) { return; }
    const ul = $("vmRecs");
    ul.replaceChildren();
    if (!res.items.length) { ul.append(el("li", "vm-mute", "저장된 기록이 없습니다.")); return; }
    for (const it of res.items) {
      const li = el("li", it.active ? "active" : "");
      const dur = `${Math.floor(it.duration_ms / 60000)}분 ${Math.round((it.duration_ms % 60000) / 1000)}초`;
      li.append(el("b", "", `${it.label || "(이름 없음)"}${it.active ? " · 기록 중" : it.complete ? "" : " · 종료 기록 없음"}`), el("small", "", `${it.name} · ${dur} · 요청 ${it.requests} · 기록 ${it.records}줄`));
      const row = el("div", "vm-row");
      const play = el("button", "btn xs", "재생");
      play.type = "button";
      play.addEventListener("click", async () => {
        try {
          const rec = await invoke("rec_load", { name: it.name });
          VM.tracker.loadRecording(rec.records || [], it.name);
          vmMsg(`기록 재생 · ${it.name} (재생 버튼을 누르면 기록을 시간순으로 볼 수 있습니다.)`, "info");
        } catch (e) { vmMsg(`기록을 열 수 없습니다: ${e}`, "bad"); }
      });
      const exp = el("button", "btn xs", "HTML 내보내기");
      exp.type = "button";
      exp.addEventListener("click", async () => {
        try {
          const path = await invoke("rec_export", { name: it.name });
          vmMsg(`기록과 재생기를 HTML 파일 하나로 저장했습니다.: ${path}`, "ok");
          invoke("rec_reveal", { name: path.split(/[\\/]/).pop() }).catch(() => {});
        } catch (e) { vmMsg(`내보내기 실패: ${e}`, "bad"); }
      });
      const rev = el("button", "btn ghost xs", "파일 위치");
      rev.type = "button";
      rev.addEventListener("click", () => invoke("rec_reveal", { name: it.name }).catch((e) => vmMsg(`${e}`, "bad")));
      row.append(play, exp, rev);
      li.append(row);
      ul.append(li);
    }
  }

  listen("live-rec", (e) => {
    const r = e.payload;
    if (VM.tracker) VM.tracker.pushLive(r);
    if (vmTrackStep(r)) vmRenderSteps();
    if (r.kind === "session.start") { VM.active = true; VM.file = (r.data || {}).file || ""; vmRenderRec(); }
    if (r.kind === "session.end") { VM.active = false; vmRenderRec(); vmLoadRecs(); }
  });
  listen("live-tick", (e) => { VM.tick = e.payload; if (VM.active) vmRenderRec(); });
  listen("live-step-done", (e) => {
    const { step, ok, cancelled } = e.payload;
    VM.running = null;
    vmRenderSteps();
    vmMsg(`${step} ${cancelled ? "취소됨" : ok ? "완료" : "일부 실패 · 기록과 PC 작업 로그를 확인하세요."}`, ok ? "ok" : "warn");
    vmLoadRecs();
  });
  listen("live-session", (e) => { VM.active = !!e.payload.active; VM.file = e.payload.file || VM.file; vmRenderRec(); });

  $("vmProbe").addEventListener("click", vmProbe);
  $("vmRecToggle").addEventListener("click", vmRecToggle);
  $("vmRecRefresh").addEventListener("click", vmLoadRecs);
  $("vmRecDir").addEventListener("click", () => invoke("rec_reveal", { name: null }).catch((e) => vmMsg(`${e}`, "bad")));
  $("vmOpenDash").addEventListener("click", () => invoke("live_open_dashboard").catch((e) => vmMsg(`관제 화면을 열지 못함: ${e}`, "bad")));
  $("vmOpenDpAudit").addEventListener("click", () => invoke("live_open_dp_audit").catch((e) => vmMsg(`사후 감사 화면을 열지 못함: ${e}`, "bad")));
  $("vmCancel").addEventListener("click", () => {
    if (!window.confirm("실행 중인 명령을 끝낼까요? (정리 명령 attack off 는 그대로 돕니다)")) return;
    invoke("live_cancel_step").catch((e) => vmMsg(`취소 실패: ${e}`, "bad"));
  });
  const sendNote = () => {
    const v = $("vmNote").value.trim();
    if (!v) return;
    invoke("live_note", { text: v }).then(() => { $("vmNote").value = ""; }).catch((e) => vmMsg(`메모를 남기지 못함: ${e}`, "bad"));
  };
  $("vmNoteBtn").addEventListener("click", sendNote);
  $("vmNote").addEventListener("keydown", (ev) => { if (ev.key === "Enter") sendNote(); });

  // 마지막으로 실환경(5-VM) 탭을 쓴 PC 는 그 탭으로 바로 연다(로컬 게이트웨이 자동 구동 없이)
  let lastMode = "";
  try { lastMode = localStorage.getItem("n2sf.mode") || ""; } catch (_) {}
  async function init() {
    S.vm = await invoke("vm_mode");
    if (!S.vm && (await invoke("get_test_mode")).split_start) {
      setLeftMode("term");
      return enterTestMode("split", "live");
    }
    if (S.vm) {
      S.auto = false;
      document.body.classList.add("vm-mode");
      $("switchVm").textContent = "PC 모드로 전환";
      $("vmSplitPane").hidden = false;
      vmPanel.setSplit(S.view === "split");
      $("tabEnv").querySelector("span").textContent = "실행 환경";
      $("tabEnv").title = "실행 환경";
      $("tabEnv").setAttribute("aria-label", "실행 환경");
      $("vmDashboard").hidden = false;
    }
    if (lastMode === "vm" && !S.vm) {
      S.auto = false;
      switchView("vm");
      banner("VM 추적을 시작합니다. PC의 Docker 서비스는 자동으로 시작되지 않습니다.", "info");
    }
    invoke("login_hint").then((p) => {
      if (p) $("loginHint").textContent = `업무 단말 계정 정보는 ${p} 파일에서 확인하세요.`;
    }).catch(() => {});
    await refresh();
  }
  init().catch((e) => banner(`초기화 실패 · ${e}`, "bad"));
})();
