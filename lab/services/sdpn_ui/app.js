"use strict";
// CUSTODY N2SF 통합 관제 콘솔 (SDPN + ML 계산 투명화 + 실시간 런타임 패킷 애니메이션 + NetFlow + n2sf_guard + OIDC + 게이트웨이 관제)
(() => {
  const $ = (id) => document.getElementById(id);
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const fmt = (n, d = 2) => (typeof n === "number" && Number.isFinite(n) ? n.toFixed(d) : "—");
  const timeStr = (ts) => (ts ? new Date(ts * 1000).toLocaleTimeString("ko-KR", { hour12: false }) : "—");

  const S = {
    snap: null,
    events: [],
    lastSeq: 0,
    selected: null,
    follow: true,
    failures: 0,
    lastAnimatedReq: null,
    animId: 0,
    sse: null,
    activeTab: "live",
    authA: null,
    authB: null,
    gwLoaded: false,
  };

  const DECISION = {
    ALLOW_EXT: { chip: "ALLOW · EXT (OHTTP)", cls: "d-ext", box: "" },
    ALLOW_INT: { chip: "ALLOW · INT", cls: "d-int", box: "v-int" },
    RESTRICT_INT: { chip: "RESTRICT → INT", cls: "d-rst", box: "v-rst" },
    HOLD: { chip: "HOLD", cls: "d-rst", box: "v-rst" },
    BLOCK: { chip: "BLOCK", cls: "d-blk", box: "v-blk" },
    QUARANTINE: { chip: "QUARANTINE + n2sf_guard", cls: "d-qrn", box: "v-blk" },
  };
  const LEVEL_KO = { high: "높음(θ1 이상)", mid: "중간(Restrict)", low: "낮음(θ2 미만)" };
  const EVENT_KO = {
    "score.calculated": "ML 신뢰도 산출",
    "route.decided": "SDPN 라우팅 결정",
    "enforcement.requested": "n2sf_guard 격리 집행",
    "threat.detected": "외부 응답 위협(R-THR)",
    "request.completed": "파이프라인 처리 완료",
    "destination.suspended": "외부 목적지 정지",
    "governance.updated": "OIDC 운영 조치",
  };

  function toast(msg) {
    const t = $("toast");
    t.textContent = msg;
    t.classList.remove("hidden");
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => t.classList.add("hidden"), 3400);
  }

  function decisionOf(d) {
    if (d.decision) return d.decision;
    return (d.codes || []).includes("S-QRN") ? "QUARANTINE" : d.action === "PASS" ? "ALLOW_EXT" : "BLOCK";
  }

  // ---- 실시간 스트림(SSE + 자동 폴백 폴링) -------------------------------------------------
  function applySnapshot(data) {
    if (!data || data.enabled === false) {
      setConnection(false, "SDPN 이 꺼져 있음(N2SF_SDPN=0)");
      return;
    }
    S.failures = 0;
    S.snap = data;
    if ((data.last_seq ?? 0) < S.lastSeq) {
      S.events = [];
      S.lastSeq = 0;
      S.lastAnimatedReq = null;
    }
    for (const e of data.events || []) S.events.push(e);
    S.events = S.events.slice(-600);
    S.lastSeq = data.last_seq ?? S.lastSeq;
    setConnection(true);
    render();
  }

  async function pollOnce() {
    try {
      const r = await fetch(`api/snapshot?since=${S.lastSeq}`, { cache: "no-store" });
      const data = await r.json();
      if (!r.ok || data.enabled === false) throw new Error(data.enabled === false ? "N2SF_SDPN=0" : `HTTP ${r.status}`);
      applySnapshot(data);
    } catch (err) {
      S.failures += 1;
      setConnection(false, err.message);
    }
  }

  function startStream() {
    if (typeof EventSource === "undefined") {
      pollOnce();
      setInterval(pollOnce, 1000);
      return;
    }
    try {
      const es = new EventSource(`api/stream?since=${S.lastSeq}`);
      S.sse = es;
      es.addEventListener("snapshot", (ev) => {
        try { applySnapshot(JSON.parse(ev.data)); } catch (_) {}
      });
      es.addEventListener("error", () => {
        $("streamBadge").textContent = "POLL FALLBACK";
        $("sidebarMode").textContent = "폴링 동기화 중";
      });
      es.onopen = () => {
        $("streamBadge").textContent = "SSE LIVE";
        $("sidebarMode").textContent = "SSE 실시간 스트림";
      };
    } catch (_) {
      pollOnce();
    }
    // 보조 동기화(최초 로드 및 연결 복구)
    pollOnce();
    setInterval(() => { if (!S.snap || S.failures > 0) pollOnce(); }, 2500);
  }

  function setConnection(ok, msg) {
    const c = $("connection");
    c.textContent = ok ? "게이트웨이 연결됨" : "연결 끊김";
    c.className = "pill " + (ok ? "pill-emerald" : "pill-red");
    $("sideDot").style.background = ok ? "var(--emerald)" : "var(--crimson)";
    const e = $("error");
    if (ok || S.failures < 2) e.classList.add("hidden");
    else {
      e.textContent = `게이트웨이 관측 API 에 닿지 못했습니다(${msg}). control·core 컨테이너가 떠 있는지 확인하세요.`;
      e.classList.remove("hidden");
    }
  }

  // ---- 메인 렌더링 ------------------------------------------------------------------------
  function render() {
    const s = S.snap;
    if (!s) return;
    $("th1").textContent = fmt(s.theta_1);
    $("th2").textContent = fmt(s.theta_2);
    $("sideTh1").textContent = fmt(s.theta_1, 1);
    $("sideTh2").textContent = fmt(s.theta_2, 1);
    $("modelBadge").textContent = s.model_kind || "ml-logreg-l2-v1.0";
    $("sideModel").textContent = s.model_kind || "ml-logreg";
    $("formulaModelTag").textContent = s.trained ? `Trained · ${s.model_kind}` : s.model_kind;

    const fc = s.flow_collector || {};
    $("sideFlow").textContent = `${fc.mode === "udp_netflow_collector" ? "UDP" : "Flow"} (${fc.flows_collected || 0})`;
    $("flowSourceBadge").textContent = fc.active ? `NetFlow UDP ${fc.listen}` : `NetFlow 수집기 (${fc.flows_collected || 0}건)`;
    $("svgFlowCount").textContent = `수집 ${fc.flows_collected || 0}건 · ${fc.bytes_observed || 0}B`;

    const fw = (s.governance || {}).n2sf_guard || {};
    const fwIso = fw.wanted_profile === "isolate" || fw.applied_profile === "isolate";
    $("sideFw").textContent = fwIso ? "ISOLATE (nft)" : `${fw.applied_profile || fw.wanted_profile || "base"}`;
    $("fwShieldRect").classList.toggle("isolated", fwIso);
    $("svgFwTag").textContent = fwIso ? "n2sf_guard: ISOLATE" : `n2sf_guard: ${fw.applied_profile || "base"}`;
    $("svgFwTag").setAttribute("class", fwIso ? "node-badge-red" : "node-badge-em");

    const k = s.kpis || {};
    const decisions = s.decisions || [];
    $("statRequests").textContent = k.total ?? 0;
    const avgMs = decisions.length ? decisions.reduce((a, d) => a + (d.latency_ms || 0), 0) / decisions.length : 0;
    $("statLatency").textContent = decisions.length ? `평균 파이프라인 지연 ${avgMs.toFixed(1)} ms` : "평균 파이프라인 지연 — ms";
    $("statRoutes").textContent = `${k.ext ?? 0} / ${k.int ?? 0}`;
    $("statRestrict").textContent = `Restrict 내부 전환 ${k.restrict ?? 0}건`;
    $("statBlocked").textContent = (k.block ?? 0) + (k.hold ?? 0) + (k.quarantine ?? 0);
    $("statThreat").textContent = `응답 위협·반입실패 ${k.threat ?? 0}건 · 격리 ${k.quarantine ?? 0}건`;

    const policyOff = s.ext && s.ext.policy_status && s.ext.policy_status !== "active";
    const held = s.ext && s.ext.held;
    const dest = $("statDestination");
    dest.textContent = policyOff ? "SUSPENDED" : held ? "HELD" : "ACTIVE";
    dest.classList.toggle("bad", Boolean(policyOff || held));
    $("destStateTag").textContent = policyOff ? "PC02" : held ? "HOLD" : "OHTTP";
    $("destStateTag").className = "badge " + (policyOff || held ? "badge-red" : "badge-emerald");
    $("statEnforcement").textContent = `n2sf_guard: ${fw.applied_profile || fw.wanted_profile || "base"} (${fw.applied_profile_id || (fwIso ? "TP-ISO-1" : "TP-LAB-1")})`;

    renderDonut(k);
    if (decisions.length && (S.follow || !decisions.find((d) => d.request === S.selected))) {
      S.selected = decisions[decisions.length - 1].request;
    }
    const sel = decisions.find((d) => d.request === S.selected);
    renderRequests(decisions);
    renderSelected(sel);
    renderTrajectory(decisions);
    renderNetflow(fc);
    renderGovernance(s);
    renderTerminals(s.terminals || []);
    renderEvalModels(s.model_meta);

    if (sel && sel.request !== S.lastAnimatedReq) {
      S.lastAnimatedReq = sel.request;
      playRuntimeAnimation(sel);
    }
  }

  // ---- 실시간 런타임 패킷 애니메이션 엔진 (SVG Path Interpolation) ------------------------
  function pointOn(pathId, t) {
    const p = $(pathId);
    if (!p || !p.getTotalLength) return { x: 456, y: 165 };
    const len = p.getTotalLength();
    return p.getPointAtLength(Math.max(0, Math.min(1, t)) * len);
  }

  function clearTopologyHighlights() {
    for (const id of ["pathTermCore", "pathCoreSdpn", "pathSdpnExt", "pathExtReturn", "pathSdpnInt", "pathSdpnBlk", "pathFwEnforce", "pathNetflow"]) {
      const el = $(id);
      if (el) el.classList.remove("act-cyan", "act-emerald", "act-amber", "act-crimson", "flowing");
    }
    for (const id of ["nodeTerminal", "nodeCore", "nodeSdpn", "nodeExt", "nodeInt", "nodeBlk"]) {
      const el = $(id);
      if (el) el.classList.remove("hi-cyan", "hi-emerald", "hi-amber", "hi-crimson");
    }
    $("shockwave").classList.add("hidden");
    $("shockwave").classList.remove("boom");
    $("fwOrb").classList.add("hidden");
  }

  function applyStaticTopology(d) {
    clearTopologyHighlights();
    if (!d) return;
    const dec = decisionOf(d);
    const blocked = d.action !== "PASS";
    const threat = (d.codes || []).some((c) => ["R-THR", "D-EVI", "D-FNO", "D-DRF", "D-SWP", "D-RPL", "N-RPL", "N-DIG", "T-RES"].includes(c));

    $("nodeTerminal").classList.add(dec === "QUARANTINE" ? "hi-crimson" : "hi-emerald");
    $("pathTermCore").classList.add(dec === "QUARANTINE" ? "act-crimson" : "act-cyan");
    $("nodeCore").classList.add(blocked && dec !== "QUARANTINE" ? "hi-crimson" : "hi-cyan");
    $("pathNetflow").classList.add("act-cyan", "flowing");

    if (d.trust_before != null || d.decision) {
      $("pathCoreSdpn").classList.add("act-cyan");
      $("nodeSdpn").classList.add(dec === "RESTRICT_INT" ? "hi-amber" : blocked ? "hi-crimson" : "hi-cyan");
    }
    if (d.route === "ext-ai" && !blocked) {
      $("pathSdpnExt").classList.add("act-cyan", "flowing");
      $("pathExtReturn").classList.add("act-emerald", "flowing");
      $("nodeExt").classList.add("hi-cyan");
    } else if (d.route === "ext-ai" && threat) {
      $("pathSdpnExt").classList.add("act-cyan");
      $("pathExtReturn").classList.add("act-crimson", "flowing");
      $("nodeExt").classList.add("hi-crimson");
      $("pathSdpnBlk").classList.add("act-crimson");
      $("nodeBlk").classList.add("hi-crimson");
    } else if (d.route === "int-ai" && !blocked) {
      const cls = dec === "RESTRICT_INT" ? "amber" : "emerald";
      $("pathSdpnInt").classList.add(`act-${cls}`, "flowing");
      $("nodeInt").classList.add(`hi-${cls}`);
    } else if (blocked) {
      $("pathSdpnBlk").classList.add("act-crimson", "flowing");
      $("nodeBlk").classList.add("hi-crimson");
      if (dec === "QUARANTINE") {
        $("pathFwEnforce").classList.add("act-crimson", "flowing");
      }
    }
  }

  function animateHop(orbEl, pathId, durationMs, token) {
    return new Promise((resolve) => {
      const t0 = performance.now();
      function frame(now) {
        if (S.animId !== token) { resolve(false); return; }
        const u = Math.min(1, (now - t0) / durationMs);
        const eased = u < 0.5 ? 2 * u * u : 1 - Math.pow(-2 * u + 2, 2) / 2;
        const pt = pointOn(pathId, eased);
        orbEl.setAttribute("transform", `translate(${pt.x.toFixed(1)},${pt.y.toFixed(1)})`);
        if (u < 1) requestAnimationFrame(frame);
        else resolve(true);
      }
      requestAnimationFrame(frame);
    });
  }

  function triggerShockwave(cx, cy) {
    const sw = $("shockwave");
    sw.setAttribute("cx", cx);
    sw.setAttribute("cy", cy);
    sw.classList.remove("hidden", "boom");
    void sw.getBoundingClientRect();
    sw.classList.add("boom");
  }

  async function playRuntimeAnimation(d) {
    if (!d) return;
    const token = ++S.animId;
    clearTopologyHighlights();

    const dec = decisionOf(d);
    const blocked = d.action !== "PASS";
    const threat = (d.codes || []).some((c) => ["R-THR", "D-EVI", "D-FNO", "D-DRF", "D-SWP", "D-RPL", "N-RPL", "N-DIG", "T-RES"].includes(c));
    const orb = $("packetOrb");
    const fwOrb = $("fwOrb");
    const status = $("animStatus");

    orb.className.baseVal = "packet-orb";
    orb.classList.remove("hidden");
    $("packetLabel").textContent = `${d.grade || "?"} · ${d.request ? d.request.slice(0, 6) : "REQ"}`;

    // Hop 1: Terminal -> Core
    status.textContent = "1/4 · mTLS 인증 · 단말 상태 · DLP 검사";
    $("nodeTerminal").classList.add("hi-emerald");
    $("pathTermCore").classList.add("act-cyan", "flowing");
    if (!(await animateHop(orb, "pathTermCore", 520, token))) return;
    $("nodeCore").classList.add("hi-cyan");
    $("pathNetflow").classList.add("act-cyan", "flowing");

    // Hop 2: Core -> SDPN ML Engine
    status.textContent = `2/4 · SDPN ML 추론 (TS ${fmt(d.trust_before ?? d.trust_after)})`;
    $("pathCoreSdpn").classList.add("act-cyan", "flowing");
    if (!(await animateHop(orb, "pathCoreSdpn", 480, token))) return;
    $("nodeSdpn").classList.add(dec === "RESTRICT_INT" ? "hi-amber" : blocked ? "hi-crimson" : "hi-cyan");

    // Hop 3: Branching
    if (d.route === "ext-ai" && !blocked) {
      status.textContent = "3/4 · OHTTP 캡슐화 → 릴레이 → 외부 AI";
      $("pathSdpnExt").classList.add("act-cyan", "flowing");
      if (!(await animateHop(orb, "pathSdpnExt", 620, token))) return;
      $("nodeExt").classList.add("hi-cyan");

      status.textContent = "4/4 · 반입 증거 대조 + R-THR 통과 → 단말 전달";
      orb.classList.add("orb-em");
      $("pathExtReturn").classList.add("act-emerald", "flowing");
      if (!(await animateHop(orb, "pathExtReturn", 560, token))) return;
    } else if (d.route === "ext-ai" && threat) {
      status.textContent = "3/4 · OHTTP 외부 AI 응답 수신";
      $("pathSdpnExt").classList.add("act-cyan", "flowing");
      if (!(await animateHop(orb, "pathSdpnExt", 520, token))) return;
      $("nodeExt").classList.add("hi-crimson");

      status.textContent = "4/4 · 외부 응답 위협(R-THR) 탐지! 전달 차단 + ML 신뢰도 하향";
      orb.classList.add("orb-red");
      $("packetLabel").textContent = "R-THR!";
      $("pathExtReturn").classList.add("act-crimson", "flowing");
      if (!(await animateHop(orb, "pathExtReturn", 540, token))) return;
      triggerShockwave(608, 156);
      $("pathSdpnBlk").classList.add("act-crimson", "flowing");
      $("nodeBlk").classList.add("hi-crimson");
    } else if (d.route === "int-ai" && !blocked) {
      const isRst = dec === "RESTRICT_INT";
      status.textContent = isRst ? "3/4 · TS < θ1 → 외부 차단, 내부 AI(Restrict) 전환" : "3/4 · S 등급 → 내부 AI(int-ai) 자동 배정";
      orb.classList.add(isRst ? "orb-am" : "orb-em");
      $("pathSdpnInt").classList.add(isRst ? "act-amber" : "act-emerald", "flowing");
      if (!(await animateHop(orb, "pathSdpnInt", 620, token))) return;
      $("nodeInt").classList.add(isRst ? "hi-amber" : "hi-emerald");
      status.textContent = "4/4 · 내부 AI 처리 완료 (업무 연속성 유지)";
    } else {
      status.textContent = dec === "QUARANTINE" ? "3/4 · TS < θ2 + 위험 확인 → S-QRN 격리 집행" : `3/4 · 게이트웨이 차단 (${(d.codes || []).join(",")})`;
      orb.classList.add("orb-red");
      $("pathSdpnBlk").classList.add("act-crimson", "flowing");
      if (!(await animateHop(orb, "pathSdpnBlk", 560, token))) return;
      $("nodeBlk").classList.add("hi-crimson");
      triggerShockwave(682, 288);

      if (dec === "QUARANTINE") {
        status.textContent = "4/4 · n2sf_guard 커널 방화벽(TP-ISO-1 isolate) 자동 잠금!";
        fwOrb.classList.remove("hidden");
        $("pathFwEnforce").classList.add("act-crimson", "flowing");
        if (!(await animateHop(fwOrb, "pathFwEnforce", 760, token))) return;
        triggerShockwave(104, 165);
        $("nodeTerminal").classList.add("hi-crimson");
      }
    }

    if (S.animId === token) {
      orb.classList.add("hidden");
      fwOrb.classList.add("hidden");
      status.textContent = `완료 · ${d.latency_ms ? d.latency_ms.toFixed(1) + "ms" : "실시간"}`;
      applyStaticTopology(d);
    }
  }

  // ---- 선택 요청 상세 + 14종 ML 계산 투명화 렌더링 ----------------------------------------
  function renderSelected(d) {
    if (!d) return;
    const dec = decisionOf(d);
    const meta = DECISION[dec] || DECISION.BLOCK;
    const blocked = d.action !== "PASS";
    const threat = (d.codes || []).some((c) => ["R-THR", "D-EVI", "D-FNO", "D-DRF", "D-SWP", "D-RPL", "N-RPL", "N-DIG", "T-RES"].includes(c));

    const chip = $("decision");
    chip.textContent = blocked && dec !== "QUARANTINE" && dec !== "BLOCK" ? `${meta.chip} → ${d.action}` : meta.chip;
    chip.className = "decision " + (blocked ? (dec === "QUARANTINE" ? "d-qrn" : "d-blk") : meta.cls);
    $("verdictBox").className = "verdict " + (blocked ? "v-blk" : meta.box);
    $("reason").textContent = threat
      ? `외부 응답 위협 탐지(${d.codes.join(", ")}) → 전달 차단, 같은 단말 ML 신뢰도에 즉시 반영`
      : (d.reason_ko || (dec === "QUARANTINE" ? "격리된 단말: core 차단 + n2sf_guard isolate" : "게이트웨이 결정적 판정"));
    $("decisionDetail").textContent = `코드 ${(d.codes || []).join(" · ") || "-"} | TS ${fmt(d.trust_before)} → ${fmt(d.trust_after)} (${LEVEL_KO[d.level_after] || "-"}) | 목적지 ${d.route || "없음"} | 지연 ${fmt(d.latency_ms, 1)}ms`;
    $("requestBadge").textContent = `REQ ${d.request || "-"}`;
    $("requestBadge").className = "pill pill-cyan";
    $("grade").textContent = d.grade ? `${d.grade} 등급` : "등급 미확인";

    $("svgTerminalId").textContent = `단말 ${d.terminal || "-"}`;
    $("svgGradeBadge").textContent = d.grade ? `등급 ${d.grade} · ${(d.codes || [])[0] || d.action}` : d.action;
    $("svgTrustVal").textContent = `TS ${fmt(d.trust_after)} · ${d.flow_source === "netflow_udp_collector" ? "NetFlow UDP" : "NetFlow"}`;
    $("svgRuleTag").textContent = d.rule_row ? `규칙 ${d.rule_row} 매칭` : (d.decision || d.action);
    $("svgRthrBadge").textContent = threat ? `⚠ R-THR 탐지 (${(d.threats || []).map((t) => t.rule_id).join(",") || "차단"})` : "R-THR 응답 위협 감시";
    $("svgRthrBadge").setAttribute("class", threat ? "node-badge-red" : "node-badge-muted");

    // 9단계 파이프라인 레일 갱신
    const stageMap = {};
    for (const st of d.stages || []) stageMap[st.stage] = st;
    document.querySelectorAll("#stageRail .st-item").forEach((el) => {
      const name = el.dataset.stage;
      const st = stageMap[name];
      el.className = "st-item";
      const sm = el.querySelector("small");
      if (!st || st.result === "not_reached") {
        sm.textContent = "—";
      } else {
        const res = st.result;
        if (res === "pass") el.classList.add(name === "dlp" && dec === "RESTRICT_INT" ? "st-warn" : "st-pass");
        else if (res === "block" || res === "error") el.classList.add("st-fail");
        else if (res === "hold" || res === "skipped" || res === "unknown") el.classList.add("st-warn");
        sm.textContent = st.latency_ms ? `${Number(st.latency_ms).toFixed(1)}ms` : res;
      }
    });

    // 동적 할당 매트릭스 매칭 행 강조
    document.querySelectorAll("#allocMatrix tr").forEach((tr) => {
      tr.classList.toggle("matched-rule", Boolean(d.rule_row && tr.dataset.rule === d.rule_row));
    });

    renderCandidates(d);
    renderMathInspector(d);
    renderTimeline(d);
  }

  function renderMathInspector(d) {
    const term = (S.snap.terminals || []).find((t) => t.terminal === d.terminal);
    const ts = d.trust_after ?? (term ? term.trust : null);
    const tsFlow = d.ts_flow_after ?? (term ? term.ts_flow : null);
    $("combinedScore").textContent = fmt(ts);
    $("flowScore").textContent = fmt(tsFlow);
    if (typeof ts === "number") {
      $("gaugeNeedle").style.left = `${Math.max(0, Math.min(100, ts * 100)).toFixed(1)}%`;
    }

    const rc = d.risk_check || (term && term.risk_check) || { confirmed_violations: 0, confirmed_threshold: 2, c_attempts: 0, c_threshold: 3, high_risk: false };
    const quEl = $("quState");
    quEl.textContent = rc.high_risk ? "1 (위험 확인 충족!)" : "0 (미충족)";
    quEl.classList.toggle("hot", Boolean(rc.high_risk));
    $("quDetail").textContent = `결정적 위반 ${rc.confirmed_violations}/${rc.confirmed_threshold} · C등급 시도 ${rc.c_attempts}/${rc.c_threshold}`;

    // 치환 수식 + 14종 계산표
    const calc = d.calculation_after || d.calculation_before || (term && term.calculation);
    const comb = calc && calc.combined_model;
    if (comb) {
      const sumTerms = (comb.terms || []).reduce((acc, t) => acc + (t.contribution || 0), 0);
      $("formulaSubst").innerHTML =
        `b = <code>${fmt(comb.bias, 3)}</code>, Σ(wᵢ·zᵢ) = <code class="${sumTerms > 0 ? "neg" : ""}">${sumTerms >= 0 ? "+" : ""}${fmt(sumTerms, 3)}</code>, ` +
        `c = <code>${fmt(comb.logit_shift ?? 0, 2)}</code>, T = <code>${fmt(comb.temperature ?? 1, 2)}</code><br>` +
        `→ z_cal = <code>${fmt(comb.scaled_logit ?? comb.logit, 3)}</code> → p_risk = σ(z_cal) = <b class="${comb.risk_prob >= 0.3 ? "neg" : ""}">${fmt(comb.risk_prob, 4)}</b> → <b>TS = ${fmt(comb.trust, 4)}</b>`;

      $("calcFlowSrc").textContent = `출처: ${d.flow_source || (term && term.flow_source) || "netflow"}`;
      const sortedTerms = (comb.terms || []).slice().sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution));
      $("calcTerms").innerHTML = sortedTerms.map((t) => {
        const cCls = t.contribution > 0.05 ? "pos-c" : t.contribution < -0.05 ? "neg-c" : "";
        return `<tr><td>${esc(t.label)}<small>${t.group === "flow" ? "NetFlow" : "Gateway"} · μ=${t.mean} σ=${t.std}</small></td>` +
          `<td>${fmt(t.raw, 3)}</td><td>${t.z_score >= 0 ? "+" : ""}${fmt(t.z_score, 2)}</td>` +
          `<td>${t.weight >= 0 ? "+" : ""}${fmt(t.weight, 3)}</td>` +
          `<td class="${cCls}">${t.contribution >= 0 ? "+" : ""}${fmt(t.contribution, 3)}</td></tr>`;
      }).join("");
    }

    const contrib = (d.contributors_after || (term ? term.contributors : []) || []).filter((c) => (c.delta ?? 0) < -0.0005);
    $("contributions").innerHTML = contrib.length
      ? contrib.sort((a, b) => a.delta - b.delta).map((c) =>
        `<div class="contribution"><span>${esc(c.label || c.feature)}</span><div class="bar-bg"><div class="bar" style="width:${Math.min(100, (-c.delta / 0.7) * 100)}%"></div></div><b>${c.delta.toFixed(3)}</b></div>`).join("")
      : '<p class="empty">위험 기여 요인 없음 (정상 저위험 프로파일)</p>';
  }

  function renderDonut(k) {
    const parts = [["#06b6d4", k.ext || 0], ["#10b981", k.int || 0], ["#f59e0b", k.hold || 0], ["#f43f5e", (k.block || 0) + (k.quarantine || 0)]];
    $("legExt").textContent = k.ext || 0;
    $("legInt").textContent = k.int || 0;
    $("legHold").textContent = k.hold || 0;
    $("legBlk").textContent = (k.block || 0) + (k.quarantine || 0);
    const total = parts.reduce((a, p) => a + p[1], 0);
    const r = 42, c = 2 * Math.PI * r;
    let off = 0, arcs = "";
    for (const [color, n] of parts) {
      if (!n || !total) continue;
      const len = (n / total) * c;
      arcs += `<circle r="${r}" cx="54" cy="54" fill="none" stroke="${color}" stroke-width="13" stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-off}" transform="rotate(-90 54 54)"/>`;
      off += len;
    }
    $("liveDonut").innerHTML = `<svg viewBox="0 0 108 108" width="108" height="108"><circle r="${r}" cx="54" cy="54" fill="none" stroke="#182438" stroke-width="13"/>${arcs}` +
      `<text x="54" y="52" text-anchor="middle" font-size="18" font-weight="800" fill="#fff" font-family="ui-monospace,monospace">${total}</text>` +
      `<text x="54" y="67" text-anchor="middle" font-size="9.5" fill="#64748b">TOTAL</text></svg>`;
  }

  function renderRequests(decisions) {
    const list = $("requestList");
    if (!decisions.length) { list.innerHTML = '<p class="empty">아직 요청이 없습니다.</p>'; return; }
    list.innerHTML = decisions.slice().reverse().map((d) => {
      const dec = decisionOf(d);
      const chip = d.action === "PASS" ? ((DECISION[dec] || {}).chip || dec) : `${d.action} · ${(d.codes || [])[0] || ""}`;
      return `<button class="request-item${d.request === S.selected ? " selected" : ""}" data-req="${esc(d.request)}" type="button">` +
        `${esc(chip)} · ${esc(d.grade || "-")}` +
        `<small>${timeStr(d.ts)} · ${esc(d.route || "차단")} · TS ${fmt(d.trust_after)} · ${fmt(d.latency_ms, 1)}ms</small></button>`;
    }).join("");
  }

  function renderCandidates(d) {
    const rows = d.candidates || [];
    $("candidates").innerHTML = rows.length ? rows.map((c) =>
      `<tr><td><b>${esc(c.id)}</b>${c.requested ? "<small>단말 요청</small>" : ""}</td><td>${esc(c.zone)}</td>` +
      `<td class="${c.eligible ? "ok" : "bad"}">${c.eligible ? "적격" : "제외"}</td><td>${esc((c.exclusions || []).join(", ") || "-")}</td>` +
      `<td>${c.selected ? (d.action === "PASS" ? '<span class="ok">선택·처리</span>' : '<span class="bad">선택·차단</span>') : "-"}</td></tr>`).join("")
      : '<tr><td colspan="5" class="empty">라우팅 전 단계 차단(격리·인증·형식)</td></tr>';
  }

  function renderNetflow(fc) {
    $("nfBadge").textContent = fc.active ? `UDP ${fc.listen}` : "NetFlow Collector";
    $("nfStats").textContent = `수집 ${fc.flows_collected || 0}건 · UDP ${fc.udp_datagrams || 0}pkt · ${fc.bytes_observed || 0} B`;
    const rows = (fc.recent_flows || []).slice().reverse().slice(0, 12);
    $("netflowRows").innerHTML = rows.length ? rows.map((r) =>
      `<tr><td>${timeStr(r.ts)}</td><td>${esc(r.src_ip)}:${r.src_port} → ${esc(r.dst_ip)}:${r.dst_port}</td>` +
      `<td>${esc(r.proto)}</td><td>${r.src_bytes} / ${r.dst_bytes}</td><td>${fmt(r.duration_ms, 1)}</td>` +
      `<td class="${r.action === "PASS" ? "ok" : "bad"}">${esc(r.tcp_flags)}</td></tr>`).join("")
      : '<tr><td colspan="6" class="empty">요청이 처리되면 실제 전송 계층 NetFlow 레코드가 기록됩니다.</td></tr>';
  }

  function renderTimeline(d) {
    const evs = S.events.filter((e) => e.request === d.request || (!e.request && e.terminal === d.terminal && e.ts >= d.ts - 3 && e.ts <= d.ts + 3));
    $("timeline").innerHTML = evs.length ? evs.map((e) => {
      let text = "";
      if (e.type === "score.calculated") text = `TS ${fmt(e.trust)} (흐름 ${fmt(e.ts_flow)}) · logit ${fmt(e.logit, 3)} · ${e.model_kind || "ML"} · ${e.flow_source || ""}`;
      else if (e.type === "route.decided") text = `${e.decision_ko || e.decision} · ${e.reason_ko || ""}${e.rule_row ? " [" + e.rule_row + "]" : ""}${e.code ? " · " + e.code : ""}`;
      else if (e.type === "threat.detected") text = `${(e.codes || []).join(", ")}${e.rules && e.rules.length ? " · 규칙 " + e.rules.join(", ") : ""} → TS ${fmt(e.trust_after)}`;
      else if (e.type === "request.completed") text = `${e.action} · ${(e.codes || []).join(", ")} · ${e.route || "경로 없음"} · TS ${fmt(e.trust_after)} (${fmt(e.latency_ms, 1)}ms)`;
      else text = e.detail || e.action || "";
      return `<div class="event"><time>${timeStr(e.ts)}</time><b>${esc(EVENT_KO[e.type] || e.type)}</b><span>${esc(text)}</span></div>`;
    }).join("") : '<p class="empty">이 요청의 이벤트가 없습니다.</p>';
  }

  function renderTrajectory(decisions) {
    const pts = decisions.slice(-40);
    if (!pts.length) {
      $("liveTrajectory").innerHTML = '<p class="empty">요청이 누적되면 실시간 신뢰도 곡선이 표시됩니다.</p>';
      return;
    }
    const W = 680, H = 148, L = 36, R = 12, T = 10, B = 22;
    const x = (i) => L + (pts.length === 1 ? (W - L - R) / 2 : (i * (W - L - R)) / (pts.length - 1));
    const y = (v) => T + (1 - Math.max(0, Math.min(1, v))) * (H - T - B);
    const th = (v, color, text) => `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="${color}" stroke-dasharray="4 4" stroke-opacity="0.7"/><text x="${L - 5}" y="${y(v) + 3.5}" font-size="9.5" text-anchor="end" fill="${color}" font-family="ui-monospace,monospace">${text}</text>`;
    const color = (d) => (d.action !== "PASS" ? "#f43f5e" : d.decision === "RESTRICT_INT" ? "#f59e0b" : d.route === "int-ai" ? "#10b981" : "#06b6d4");
    const line = pts.map((d, i) => `${i ? "L" : "M"}${x(i)},${y(d.trust_after ?? 0)}`).join(" ");
    const dots = pts.map((d, i) => `<circle data-dot-req="${esc(d.request)}" cx="${x(i)}" cy="${y(d.trust_after ?? 0)}" r="${d.request === S.selected ? 6 : 4}" fill="${color(d)}" stroke="#060a11" stroke-width="1.8" style="cursor:pointer"><title>${esc(d.request)} · ${esc(d.decision || d.action)} · TS ${fmt(d.trust_after)}</title></circle>`).join("");
    $("liveTrajectory").innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="ML 신뢰도 추이">` +
      `<rect x="${L}" y="${y(1)}" width="${W - L - R}" height="${y(0.7) - y(1)}" fill="rgba(16,185,129,0.08)"/>` +
      `<rect x="${L}" y="${y(0.7)}" width="${W - L - R}" height="${y(0.4) - y(0.7)}" fill="rgba(245,158,11,0.08)"/>` +
      `<rect x="${L}" y="${y(0.4)}" width="${W - L - R}" height="${y(0) - y(0.4)}" fill="rgba(244,63,94,0.09)"/>` +
      th(S.snap.theta_1, "#10b981", "θ1") + th(S.snap.theta_2, "#f43f5e", "θ2") +
      `<path d="${line}" fill="none" stroke="#475569" stroke-width="1.8"/>${dots}` +
      `<text x="${L}" y="${H - 5}" font-size="9.5" fill="#06b6d4">● 외부 OHTTP</text>` +
      `<text x="${L + 84}" y="${H - 5}" font-size="9.5" fill="#10b981">● 내부 AI</text>` +
      `<text x="${L + 150}" y="${H - 5}" font-size="9.5" fill="#f59e0b">● Restrict</text>` +
      `<text x="${L + 220}" y="${H - 5}" font-size="9.5" fill="#f43f5e">● 차단·격리</text></svg>`;
  }

  function renderGovernance(s) {
    const g = s.governance || { quarantined: [] };
    const fw = g.n2sf_guard || {};
    const iso = fw.wanted_profile === "isolate" || fw.applied_profile === "isolate";
    $("fwPanel").classList.toggle("isolated", iso);
    $("fwProfileText").textContent = `${fw.table || "inet n2sf_term"} · ${fw.applied_profile || fw.wanted_profile || "base"} (${fw.applied_profile_id || (iso ? "TP-ISO-1" : "TP-LAB-1")})`;
    $("fwSyncPill").textContent = fw.synced ? "nftables 동기화됨" : fw.linked ? "지시 전파됨" : "core 집행";
    $("fwSyncPill").className = "pill " + (iso ? "pill-red" : fw.synced ? "pill-emerald" : "pill-cyan");
    $("fwMetaText").textContent = `집행기: ${fw.enforcer || "nft"} · 규칙 해시: ${fw.profile_sha256 || "—"} · 적용 목록 해시: ${fw.listing_sha256 || "—"}${fw.drift ? " · ⚠ 변조 감지(drift)" : ""}`;

    $("quarantineCount").textContent = `${(g.quarantined || []).length}건`;
    $("extHold").textContent = g.ext_hold ? `보류 중(${g.ext_hold.by})` : "없음";
    const badge = $("enforcementBadge");
    badge.textContent = (g.quarantined || []).length ? "격리 + n2sf_guard 집행" : g.ext_hold ? "외부 목적지 보류" : "정상 운용";
    badge.className = "pill " + ((g.quarantined || []).length || g.ext_hold ? "pill-red" : "pill-emerald");

    $("quarantineList").innerHTML = (g.quarantined || []).map((q) =>
      `<div class="q-item"><b>격리 단말 ${esc(q.terminal)}</b> · ${esc(q.reason === "ADMIN" ? "OIDC 관리자 격리" : "ML TS < θ2 + 위험 확인")} · ${timeStr(q.since)}` +
      `<br>해제 요청: ${q.resume_request ? esc(q.resume_request.by) + " (" + timeStr(q.resume_request.at) + ")" : "없음"}` +
      `<div class="admin-controls"><button class="btn-outline btn-sm" data-gov="request_resume" data-term="${esc(q.terminal)}" data-who="A" type="button">OIDC 관리자 A · 해제 요청</button>` +
      `<button class="btn-primary btn-sm" data-gov="approve_resume" data-term="${esc(q.terminal)}" data-who="B" type="button">OIDC 관리자 B · 승인</button></div></div>`).join("");
    $("extBox").innerHTML = g.ext_hold ? `<div class="ext-box"><b>외부 목적지 보류</b> · ${esc(g.ext_hold.by)} · ${timeStr(g.ext_hold.at)}<br>재개 요청: ${g.ext_resume_request ? esc(g.ext_resume_request.by) : "없음"}` +
      `<div class="admin-controls"><button class="btn-outline btn-sm" data-gov="request_ext_resume" data-who="A" type="button">OIDC 관리자 A · 재개 요청</button>` +
      `<button class="btn-primary btn-sm" data-gov="approve_ext_resume" data-who="B" type="button">OIDC 관리자 B · 승인</button></div></div>` : "";
  }

  function renderTerminals(terms) {
    $("terminals").innerHTML = terms.length ? terms.map((t) =>
      `<tr class="term-row${t.quarantined ? " q" : ""}"><td class="codes">${esc(t.terminal)}</td><td><b>${fmt(t.trust)}</b></td><td>${fmt(t.ts_flow)}</td>` +
      `<td><span class="lvl lvl-${t.level}">${t.quarantined ? "격리" : esc(LEVEL_KO[t.level])}</span></td><td class="codes">${esc(t.flow_source || "netflow")}</td>` +
      `<td>${esc(t.grade_hwm)}</td><td>${t.requests}</td><td>${t.counters.label_mismatches}</td><td>${t.counters.policy_risk}</td>` +
      `<td>${t.counters.path_downgrade}</td><td>${t.counters.inbound_fail}${t.counters.response_threat ? ` (R-THR ${t.counters.response_threat})` : ""}</td>` +
      `<td>${t.counters.egress_bytes}</td><td>${t.quarantined ? "-" : `<button class="btn-outline btn-xs" data-gov="quarantine" data-term="${esc(t.terminal)}" data-who="A" type="button">격리</button>`}</td></tr>`).join("")
      : '<tr><td colspan="13" class="empty">아직 관측한 단말이 없습니다.</td></tr>';
  }

  // ---- 정량 평가 차트 (ML vs NetFlow-Only vs Heuristic) -----------------------------------
  function renderEvalModels(meta) {
    if (!meta || !meta.evaluation) return;
    const ev = meta.evaluation;
    const ml = ev.ml_combined || {};
    const fl = ev.ml_flow_only || {};
    const hu = ev.baseline_heuristic || {};
    $("evalAucPill").textContent = `ROC-AUC ${fmt(ml.roc_auc, 3)} · F1 ${fmt(ml.f1, 3)}`;

    const metrics = [
      { label: "Accuracy", k: "accuracy" },
      { label: "Precision", k: "precision" },
      { label: "Recall", k: "recall" },
      { label: "F1 Score", k: "f1" },
      { label: "ROC-AUC", k: "roc_auc" },
    ];
    const W = 540, H = 195, L = 32, R = 14, T = 26, B = 28;
    const plotW = W - L - R, plotH = H - T - B;
    const grpW = plotW / metrics.length;
    const bars = metrics.map((m, i) => {
      const gx = L + i * grpW + 10;
      const vals = [
        { v: ml[m.k] || 0, c: "#06b6d4", name: "ML 결합" },
        { v: hu[m.k] || 0, c: "#10b981", name: "휴리스틱" },
        { v: fl[m.k] || 0, c: "#64748b", name: "흐름단독" },
      ];
      return vals.map((b, j) => {
        const bh = Math.max(2, b.v * plotH);
        const bx = gx + j * 22;
        const by = T + plotH - bh;
        return `<rect x="${bx}" y="${by}" width="18" height="${bh}" rx="3" fill="${b.c}"><title>${m.label} (${b.name}): ${(b.v * 100).toFixed(1)}%</title></rect>` +
          `<text x="${bx + 9}" y="${by - 4}" text-anchor="middle" font-size="8.5" fill="#cbd5e1" font-family="ui-monospace,monospace">${(b.v * 100).toFixed(0)}</text>`;
      }).join("") + `<text x="${gx + 31}" y="${H - 8}" text-anchor="middle" font-size="10" fill="#94a3b8">${m.label}</text>`;
    }).join("");

    $("evalCompareChart").innerHTML = `<svg viewBox="0 0 ${W} ${H}">` +
      `<text x="${L}" y="13" font-size="10" fill="#06b6d4">■ ML 결합(14종)</text>` +
      `<text x="${L + 115}" y="13" font-size="10" fill="#10b981">■ 기존 휴리스틱</text>` +
      `<text x="${L + 225}" y="13" font-size="10" fill="#64748b">■ NetFlow 단독(8종)</text>` +
      `<line x1="${L}" x2="${W - R}" y1="${T + plotH}" y2="${T + plotH}" stroke="#25364f"/>${bars}</svg>`;

    const cm = ml.confusion_matrix || {};
    $("evalConfusion").innerHTML =
      `<div class="cm-cell"><span>True Positive</span><b class="ok">${cm.tp ?? 0}</b></div>` +
      `<div class="cm-cell"><span>True Negative</span><b class="ok">${cm.tn ?? 0}</b></div>` +
      `<div class="cm-cell"><span>False Positive (FPR ${((ml.fpr || 0) * 100).toFixed(1)}%)</span><b style="color:#fbbf24">${cm.fp ?? 0}</b></div>` +
      `<div class="cm-cell"><span>False Negative (우회 한계)</span><b class="bad">${cm.fn ?? 0}</b></div>`;
  }

  // ---- OIDC 인증 & 실제 JWT 기반 2인 승인 -------------------------------------------------
  function getToken(who) {
    return (who === "B" ? $("tokenB") : $("tokenA")).value.trim().replace(/^Bearer\s+/i, "");
  }

  async function verifyToken(who) {
    const tok = getToken(who);
    const tag = $(who === "B" ? "statusB" : "statusA");
    if (!tok) { tag.textContent = "미인증"; tag.className = "oidc-tag"; return false; }
    try {
      const r = await fetch("api/auth-info", { headers: { Authorization: `Bearer ${tok}` }, cache: "no-store" });
      const data = await r.json();
      if (data.authenticated) {
        tag.textContent = `인증됨: ${data.sub}`;
        tag.className = "oidc-tag ok";
        if (who === "A") S.authA = data; else S.authB = data;
        $("sideAuth").textContent = `OIDC: ${data.sub}`;
        return true;
      }
      tag.textContent = "검증 실패";
      tag.className = "oidc-tag bad";
      return false;
    } catch (_) {
      tag.textContent = "오류";
      return false;
    }
  }

  async function loadDemoTokens(silent = false) {
    try {
      const r = await fetch("api/demo-tokens", { cache: "no-store" });
      if (!r.ok) {
        if (!silent) toast("시연 OIDC 토큰 자동 연동 불가(수동으로 관리자 JWT 를 입력하세요).");
        return false;
      }
      const data = await r.json();
      const t = data.tokens || {};
      if (t["admin-author"]) $("tokenA").value = t["admin-author"];
      else if (t.admin) $("tokenA").value = t.admin;
      if (t.admin) $("tokenB").value = t.admin;
      await verifyToken("A");
      await verifyToken("B");
      if (!silent) toast("실제 서명된 OIDC 관리자 A/B JWT 연동 완료");
      if (S.activeTab === "gateway" || S.activeTab === "eval") loadGatewayUnified();
      return true;
    } catch (_) {
      return false;
    }
  }

  async function gov(action, who, terminal) {
    let tok = getToken(who);
    if (!tok) {
      const loaded = await loadDemoTokens(true);
      tok = getToken(who);
      if (!loaded || !tok) {
        toast("OIDC 관리자 JWT 가 필요합니다(04 카드에서 인증).");
        return;
      }
    }
    try {
      const r = await fetch("api/gov", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${tok}` },
        body: JSON.stringify({ action, terminal }),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error((data.error && (data.error.message || data.error.code || data.error.reason)) || `HTTP ${r.status}`);
      toast(`OIDC 승인 처리 완료: ${action}`);
      pollOnce();
      if (S.gwLoaded) loadGatewayUnified();
    } catch (err) {
      toast(`거부됨: ${err.message}`);
    }
  }

  // ---- 통합 게이트웨이 관제 (/admin/*, /admin/pathmon/*, /admin/experiments) ---------------
  async function authJson(path) {
    const tok = getToken("B") || getToken("A");
    if (!tok) return null;
    const r = await fetch(path, { headers: { Authorization: `Bearer ${tok}` }, cache: "no-store" });
    if (!r.ok) return null;
    return r.json();
  }

  async function loadGatewayUnified() {
    const tok = getToken("B") || getToken("A");
    if (!tok) return;
    S.gwLoaded = true;
    $("gwAuthBanner").classList.add("hidden");
    const [pol, recs, terms, audit, rules, ohttp, exps] = await Promise.all([
      authJson("/admin/policy"),
      authJson("/admin/records?limit=15"),
      authJson("/admin/terminals"),
      authJson("/admin/audit?limit=15"),
      authJson("/admin/pathmon/rules"),
      authJson("/admin/pathmon/ohttp"),
      authJson("/admin/experiments"),
    ]);

    if (pol) {
      $("gwPolicyVer").textContent = pol.policy_version || "—";
      $("gwPolicySub").textContent = `발행 #${pol.issue ?? "-"} · 범위표 ${pol.scope_version || "-"}`;
      const relays = (pol.transport && pol.transport.relays) || [];
      $("gwRelayMode").textContent = (pol.transport && pol.transport.mode) || "ohttp";
      $("gwOhttpSub").textContent = `릴레이 ${relays.length}개 · 키 핀 ${(pol.transport && pol.transport.key_pins || []).length}건`;
    }
    if (ohttp && ohttp.primary_relay) {
      $("gwOhttpSub").textContent = `주 릴레이 ${ohttp.primary_relay} · 키 핀 ${ohttp.pin_ok === false ? "불일치" : "정상"}`;
    }
    if (terms) {
      const c = terms.counts || {};
      $("gwTermCount").textContent = `${(terms.terminals || []).length}대`;
      $("gwTermSub").textContent = `허용 ${c.allowed || 0} · 격리 ${c.isolated || 0} · 시한초과 ${c.stale || 0}`;
      $("gwTerminals").innerHTML = (terms.terminals || []).length
        ? terms.terminals.map((t) =>
          `<tr><td class="codes">${esc((t.terminal_ref || "").slice(0, 12))}</td>` +
          `<td><span class="lvl ${t.state === "allowed" ? "lvl-high" : t.state === "isolated" ? "lvl-low" : "lvl-mid"}">${esc(t.state)}</span></td>` +
          `<td class="codes">${esc(t.enforcer || "-")}</td><td class="codes">${esc(t.applied_profile || t.profile_id || "-")}</td>` +
          `<td class="${t.rules_match ? "ok" : "bad"}">${t.rules_match ? "일치" : "불일치"}</td><td>${t.age_seconds ?? "-"}</td></tr>`).join("")
        : '<tr><td colspan="6" class="empty">등록된 단말 보고가 없습니다.</td></tr>';
    }
    if (recs && recs.records) {
      $("gwRecords").innerHTML = recs.records.length
        ? recs.records.map((r) =>
          `<tr><td class="codes">${timeStr(r.ts)}</td><td class="codes">${esc((r.request_ref || "").slice(0, 12))}</td>` +
          `<td><b>${esc(r.aggregate_grade || "-")}</b></td><td class="codes">${esc(r.dest_id || "-")} · ${esc(r.path_mode || "-")}</td>` +
          `<td class="${r.action === "PASS" ? "ok" : "bad"}">${esc(r.action)} (${esc((r.codes || []).join(","))})</td></tr>`).join("")
        : '<tr><td colspan="5" class="empty">판정 기록이 없습니다.</td></tr>';
    }
    if (rules && rules.rules) {
      $("gwPathRules").innerHTML = rules.rules.map((r) =>
        `<tr><td class="codes">${esc(r.rule_id)}</td><td>${esc(r.name || r.description || r.rule_id)}</td>` +
        `<td class="codes">${r.hits ?? 0}</td><td><span class="lvl ${(r.hits || 0) > 0 ? "lvl-mid" : "lvl-high"}">${(r.hits || 0) > 0 ? "발동 이력" : "정상"}</span></td></tr>`).join("");
    }
    if (audit && audit.trail) {
      const ok = audit.trail.verify && audit.trail.verify.ok;
      $("gwAuditBadge").textContent = ok ? "CHAIN OK" : "BROKEN";
      $("gwAuditBadge").className = "badge " + (ok ? "badge-emerald" : "badge-red");
      $("gwAuditCount").textContent = `${audit.count ?? 0}건`;
      $("gwAuditSub").textContent = ok ? "HMAC-SHA256 사슬 무결성 검증됨" : "사슬 불일치 감지";
      $("gwAuditRows").innerHTML = (audit.rows || []).slice(0, 12).map((r) =>
        `<tr><td class="codes">${timeStr(r.ts)}</td><td class="codes">${esc(r.kind)}</td>` +
        `<td class="codes">${esc((r.actor_ref || "-").slice(0, 12))}</td><td>${esc(r.action || r.policy_version || r.request_ref?.slice(0, 12) || "-")}</td></tr>`).join("");
    }
    if (exps && exps.results) {
      renderOhttpExperiments(exps.results);
    }
  }

  function renderOhttpExperiments(res) {
    const box = $("evalOhttpBox");
    const rows = [];
    const fr = res.fr_tst_05;
    if (fr && Array.isArray(fr.cases)) {
      for (const c of fr.cases) {
        const acc = typeof c.accuracy === "number" ? `${(c.accuracy * 100).toFixed(1)}%` : "—";
        const ci = c.ci_95 ? `[${(c.ci_95[0] * 100).toFixed(1)}%, ${(c.ci_95[1] * 100).toFixed(1)}%]` : "";
        rows.push(`<div class="ohttp-row"><div><b>${esc(c.id || c.name)}</b><small>${esc(c.label || c.config || "")}</small></div>` +
          `<div style="text-align:right"><b>귀속률 ${acc}</b><small>95% CI ${ci} · ${c.passed ? "기준 충족" : "확인 필요"}</small></div></div>`);
      }
    }
    const o01 = res.o01;
    if (o01 && Array.isArray(o01.paths)) {
      for (const p of o01.paths) {
        rows.push(`<div class="ohttp-row"><div><b>O01 · ${esc(p.path || p.name)}</b><small>릴레이 평문 노출 ${p.relay_plaintext ?? 0}건 · 노드 기관식별 필드 ${p.node_inst_fields ?? 0}건</small></div>` +
          `<span class="lvl ${p.passed ? "lvl-high" : "lvl-low"}">${p.passed ? "충족" : "노출"}</span></div>`);
      }
    }
    if (rows.length) box.innerHTML = rows.join("");
    else box.innerHTML =
      '<div class="ohttp-row"><div><b>AT01 · 평문 중계 (경로 ①)</b><small>기관 API 키·출발지 노출</small></div><span class="lvl lvl-low">귀속률 ~100%</span></div>' +
      '<div class="ohttp-row"><div><b>O1 · 현행 확인서 (경로 ③)</b><small>기관 키 서명·세션 연쇄 포함</small></div><span class="lvl lvl-mid">기관 귀속 가능</span></div>' +
      '<div class="ohttp-row"><div><b>O2 · 외부용 확인서 v2 (경로 ③ 제안)</b><small>공용 경계 키 + 커밋먼트 + OHTTP (조건 C1~C4)</small></div><span class="lvl lvl-high">우연 수준 1/N (충족)</span></div>';
  }

  // ---- 환경 구성 · 시스템 헬스 점검 (/sdpn/api/system-health) ------------------------------
  async function loadSystemHealth() {
    try {
      const r = await fetch("api/system-health", { cache: "no-store" });
      const h = await r.json();
      const fw = (h.sdpn && h.sdpn.n2sf_guard) || {};
      const fc = (h.sdpn && h.sdpn.flow_collector) || {};
      const items = [
        { name: "관리망 Control API (8087)", ok: h.control?.ok, detail: `정책 ${h.control?.policy_version || "-"} · 발행 #${h.control?.issue ?? "-"}` },
        { name: "게이트웨이 Core 파이프라인 (8080/8088 mTLS)", ok: h.core?.ok, detail: h.core?.ok ? `단말 mTLS ${h.core.detail?.device_mtls ? "필수" : "시험모드"} · 봉인저장소 정상` : `HTTP ${h.core?.status || 0}` },
        { name: "경로 관제 Pathmon (8086)", ok: h.pathmon?.ok, detail: h.pathmon?.ok ? "텔레메트리 · PC01~PC07 정상" : "미연결 또는 대기" },
        { name: "SDPN 학습 ML 모델", ok: Boolean(h.sdpn?.ok && h.sdpn?.trained), detail: `${h.sdpn?.model_kind || "-"} · L2 로지스틱 회귀 + Platt 보정` },
        { name: "NetFlow/IPFIX 흐름 수집기", ok: Boolean(h.sdpn?.ok), detail: `${fc.mode || "-"} (${fc.listen || "-"}) · 누적 ${fc.flows_collected || 0}건` },
        { name: "단말 방화벽 n2sf_guard 브리지", ok: Boolean(fw.linked || h.sdpn?.ok), detail: `테이블 ${fw.table || "inet n2sf_term"} · 프로필 ${fw.applied_profile || fw.wanted_profile || "base"} · 집행기 ${fw.enforcer || "-"}` },
        { name: "OIDC 관리자 인증 · HMAC 감사 사슬", ok: Boolean(h.control?.audit_chain_ok && h.oidc?.enforced), detail: `역할 ${h.oidc?.admin_role || "n2sf-admin"} 강제 · 감사 사슬 ${h.control?.audit_chain_ok ? "무결성 OK" : "확인 필요"}` },
      ];
      $("healthList").innerHTML = items.map((it) =>
        `<li class="hl-item"><div><b>${esc(it.name)}</b><small>${esc(it.detail)}</small></div>` +
        `<span class="lvl ${it.ok ? "lvl-high" : "lvl-low"}">${it.ok ? "정상" : "점검 필요"}</span></li>`).join("");
    } catch (err) {
      $("healthList").innerHTML = `<li class="hl-item"><div><b>헬스 API 오류</b><small>${esc(err.message)}</small></div><span class="lvl lvl-low">오류</span></li>`;
    }
  }

  // ---- 이벤트 바인딩 ----------------------------------------------------------------------
  function switchTab(tab) {
    S.activeTab = tab;
    document.querySelectorAll(".nav").forEach((n) => n.classList.toggle("active", n.dataset.tab === tab));
    for (const t of ["live", "gateway", "eval", "terms", "env"]) $(t + "Tab").classList.toggle("hidden", t !== tab);
    if (tab === "gateway" || tab === "eval") {
      if (!getToken("B") && !getToken("A")) loadDemoTokens(true);
      else loadGatewayUnified();
    }
    if (tab === "env") loadSystemHealth();
  }

  document.addEventListener("click", (ev) => {
    const dot = ev.target.closest("[data-dot-req]");
    if (dot) {
      S.selected = dot.getAttribute("data-dot-req");
      const ds = (S.snap && S.snap.decisions) || [];
      S.follow = ds.length && ds[ds.length - 1].request === S.selected;
      const sel = ds.find((d) => d.request === S.selected);
      render();
      if (sel) playRuntimeAnimation(sel);
      return;
    }
    const b = ev.target.closest("button");
    if (!b) return;
    if (b.dataset.req) {
      S.selected = b.dataset.req;
      const ds = (S.snap && S.snap.decisions) || [];
      S.follow = ds.length && ds[ds.length - 1].request === S.selected;
      const sel = ds.find((d) => d.request === S.selected);
      render();
      if (sel) playRuntimeAnimation(sel);
    } else if (b.dataset.gov) {
      gov(b.dataset.gov, b.dataset.who, b.dataset.term);
    } else if (b.dataset.tab) {
      switchTab(b.dataset.tab);
    }
  });

  $("replayBtn").addEventListener("click", () => {
    const ds = (S.snap && S.snap.decisions) || [];
    const sel = ds.find((d) => d.request === S.selected) || ds[ds.length - 1];
    if (!sel) { toast("재생할 요청 기록이 아직 없습니다."); return; }
    playRuntimeAnimation(sel);
  });
  $("suspendDest").addEventListener("click", () => gov("suspend_ext", "A"));
  $("resetDemo").addEventListener("click", () => {
    if (confirm("단말 신뢰도·격리·NetFlow 기록을 초기화하고 n2sf_guard 를 base 프로필로 복구할까요?")) {
      S.events = []; S.lastSeq = 0; S.selected = null; S.follow = true; S.lastAnimatedReq = null;
      gov("reset", "A");
    }
  });
  $("loadDemoTokensBtn").addEventListener("click", () => loadDemoTokens(false));
  $("quickOidcBtn").addEventListener("click", () => loadDemoTokens(false));
  $("gwConnectBtn").addEventListener("click", () => loadDemoTokens(false));
  $("gwRefreshBtn").addEventListener("click", () => loadGatewayUnified());
  $("verifyTokensBtn").addEventListener("click", async () => {
    const okA = await verifyToken("A");
    const okB = await verifyToken("B");
    toast(okA || okB ? "OIDC JWT 서명 및 n2sf-admin 역할 검증 완료" : "유효한 OIDC 관리자 JWT 가 없습니다.");
  });
  $("refreshHealthBtn").addEventListener("click", () => loadSystemHealth());

  $("expertToggle").addEventListener("change", (e) => {
    document.body.classList.toggle("expert-mode", e.target.checked);
    $("lblExpert").classList.toggle("active", e.target.checked);
    $("lblSimple").classList.toggle("active", !e.target.checked);
  });
  $("export").addEventListener("click", () => {
    const blob = new Blob([JSON.stringify({ exported_at: new Date().toISOString(), snapshot: S.snap, events: S.events }, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `custody-n2sf-observation-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  });

  // 해시 탭 지원(#live, #gateway, #eval, #terms, #env)
  const initialHash = (location.hash || "").replace("#", "");
  if (["live", "gateway", "eval", "terms", "env"].includes(initialHash)) switchTab(initialHash);

  // 초기화: 시연 환경이면 조용히 OIDC 토큰 자동 연동 시도 + 실시간 SSE 시작
  loadDemoTokens(true);
  loadSystemHealth();
  renderOhttpExperiments({});
  startStream();
})();
