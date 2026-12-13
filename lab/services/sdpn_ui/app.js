"use strict";
// CUSTODY N2SF 통합 관제 콘솔 — Swiss Editorial Light (Mockup B)
(() => {
  const $ = (id) => document.getElementById(id);
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const fmt = (n, d = 2) => (typeof n === "number" && Number.isFinite(n) ? n.toFixed(d) : "—");
  const timeStr = (ts) => (ts ? new Date(ts * 1000).toLocaleTimeString("en-GB", { hour12: false }) : "—");

  // Tauri 일체형 프레임리스 창 임베드 시 중복 상단바 자동 제거 + 시안 C 3-Pane 워크벤치 지원
  const params = new URLSearchParams(location.search);
  if (params.get("embedded") === "1") document.body.classList.add("embedded");
  const workbench = params.get("workbench") === "1";
  if (workbench) document.body.classList.add("workbench");

  const S = {
    snap: null,
    events: [],
    lastSeq: 0,
    selected: null,
    follow: true,
    failures: 0,
    lastAnimatedReq: null,
    animId: 0,
    activeTab: "live",
    activeDock: "trace",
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
  const LEVEL_KO = { high: "높음(≥θ1)", mid: "중간(Restrict)", low: "낮음(<θ2)" };
  const EVENT_KO = {
    "score.calculated": "ML 신뢰도 산출",
    "route.decided": "SDPN 라우팅 결정",
    "enforcement.requested": "n2sf_guard 격리",
    "threat.detected": "응답 위협 · 무결성",
    "request.completed": "파이프라인 완료",
    "destination.suspended": "외부 목적지 정지",
    "governance.updated": "OIDC 운영 조치",
    "integrity.failed": "응답 무결성 실패",
    "audit.sample": "사후 표본 선정",
    "audit.exported": "표본 묶음 내보냄",
    "audit.result": "사후 증명 결과",
    "audit.rejected": "증명 결과 거부",
  };
  const LAYER_KO = { certificate: "확인서", transport: "전송", precheck: "노드 사전 확인", evidence: "처리 증거" };
  const EVIDENCE_STEP_KO = ["증거 존재·형식", "승인 키 서명", "승인 모델", "확인서·본문 결속", "nonce·시한", "응답 해시"];
  const RESULT_KO = { pass: "통과", block: "실패", not_reached: "미도달", skipped: "생략" };
  const DP_OUTCOME_KO = { sampled: "표본", not_selected: "비율 밖", excluded: "대상 아님", capped: "하루 상한", off: "감사 꺼짐", error: "오류" };
  const DP_REASON_KO = {
    no_gen_meta: "생성 메타데이터 없음", not_registered: "미등록 모델", no_tokenizer: "토크나이저 없음",
    input_not_reproducible: "입력 재현 불가", capacity: "회로 용량 초과",
  };

  function toast(msg) {
    const t = $("toast");
    t.textContent = msg;
    t.classList.remove("hidden");
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => t.classList.add("hidden"), 3200);
  }

  // 외부 응답 문제를 둘로 가른다: 응답 위협(R-THR, 내용 검사) | 응답 무결성 실패(전송·노드 사전 확인·처리 증거)
  const INTEGRITY_CODES = ["T-REQ", "T-RES", "T-NET", "B-KEY", "N-SIG", "N-DIG", "N-RPL", "N-EXP", "N-DST", "N-GRD",
    "D-EVI", "D-FNO", "D-DRF", "D-SWP", "D-RPL"];
  function responseIssue(d) {
    const codes = d.codes || [];
    const bad = codes.filter((c) => INTEGRITY_CODES.includes(c));
    if (bad.length) return { kind: "integrity", label: "INTEGRITY", codes: bad };
    if (codes.includes("R-THR")) return { kind: "threat", label: "R-THR", codes: ["R-THR"] };
    return null;
  }

  function decisionOf(d) {
    if (d.decision) return d.decision;
    return (d.codes || []).includes("S-QRN") ? "QUARANTINE" : d.action === "PASS" ? "ALLOW_EXT" : "BLOCK";
  }

  // ---- 실시간 스트림 (SSE + 폴백 폴링) --------------------------------------------------
  function applySnapshot(data) {
    if (!data || data.enabled === false) {
      setConnection(false, "SDPN 비활성(N2SF_SDPN=0)");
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
    if (typeof EventSource !== "undefined") {
      try {
        const es = new EventSource(`api/stream?since=${S.lastSeq}`);
        es.addEventListener("snapshot", (ev) => { try { applySnapshot(JSON.parse(ev.data)); } catch (_) {} });
        es.onopen = () => { $("sidebarMode").textContent = "SSE LIVE"; };
        es.addEventListener("error", () => { $("sidebarMode").textContent = "POLL"; });
      } catch (_) {}
    }
    pollOnce();
    setInterval(() => { if (!S.snap || S.failures > 0) pollOnce(); }, 2500);
  }

  function setConnection(ok, msg) {
    $("connection").textContent = ok ? "연결됨" : "연결 끊김";
    $("sideDot").className = "sdot " + (ok ? "sdot-green" : "sdot-red");
    const e = $("error");
    if (ok || S.failures < 2) e.classList.add("hidden");
    else {
      e.textContent = `관측 API 연결 실패(${msg}). control·core 컨테이너 상태를 확인하세요.`;
      e.classList.remove("hidden");
    }
  }

  // ---- 메인 렌더링 ----------------------------------------------------------------------
  function render() {
    const s = S.snap;
    if (!s) return;
    const isTm = Boolean(s.test_mode || params.get("testmode") === "1");
    $("testModeTag")?.classList.toggle("hidden", !isTm);
    $("tmScenarioBtn")?.classList.toggle("hidden", !isTm);
    $("tmTermLink")?.classList.toggle("hidden", !isTm);
    if (isTm) $("sidebarMode").textContent = "TEST MODE";
    $("th1").textContent = fmt(s.theta_1);
    $("th2").textContent = fmt(s.theta_2);
    $("modelBadge").textContent = s.model_kind || "ml-logreg-l2-v1.0";
    $("sideModel").textContent = s.model_kind || "ml-logreg-l2";

    const fc = s.flow_collector || {};
    $("sideFlow").textContent = `${fc.active ? "UDP" : "Flow"} (${fc.flows_collected || 0})`;
    $("flowSourceBadge").textContent = fc.active ? `NetFlow UDP ${fc.listen} · ${fc.flows_collected || 0}건` : `NetFlow 수집 ${fc.flows_collected || 0}건`;
    $("svgFlowCount").textContent = `NetFlow UDP · ${fc.flows_collected || 0}건`;
    $("nfCountTag").textContent = fc.flows_collected || 0;

    const fw = (s.governance || {}).n2sf_guard || {};
    const qList = (s.governance || {}).quarantined || [];
    const fwIso = fw.wanted_profile === "isolate" || fw.applied_profile === "isolate";
    $("sideFw").textContent = fwIso ? "ISOLATE (nft)" : `${fw.applied_profile || "base"}`;
    $("qCountTag").textContent = qList.length;
    $("fwShieldRect").classList.toggle("isolated", fwIso);
    $("svgFwTag").textContent = fwIso ? "n2sf_guard: ISOLATE" : `n2sf_guard: ${fw.applied_profile || "base"}`;
    $("svgFwTag").setAttribute("class", fwIso ? "n-state n-red" : "n-state n-em");

    const k = s.kpis || {};
    const decisions = s.decisions || [];
    $("statRequests").textContent = k.total ?? 0;
    $("statRoutes").textContent = `외부 ${k.ext ?? 0} · 내부 ${k.int ?? 0} (Restrict ${k.restrict ?? 0})`;
    const avgMs = decisions.length ? decisions.reduce((a, d) => a + (d.latency_ms || 0), 0) / decisions.length : null;
    $("statLatency").textContent = avgMs != null ? `${avgMs.toFixed(1)} ms` : "— ms";

    const policyOff = s.ext && s.ext.policy_status && s.ext.policy_status !== "active";
    const held = s.ext && s.ext.held;
    const dest = $("statDestination");
    dest.textContent = fwIso ? "ISOLATED" : policyOff ? "SUSPENDED" : held ? "HELD" : "ACTIVE";
    dest.classList.toggle("bad", Boolean(fwIso || policyOff || held));
    $("kpiDestDot").className = "sdot " + (fwIso || policyOff ? "sdot-red" : held ? "sdot-amber" : "sdot-green");
    $("statEnforcement").textContent = `방화벽: ${fw.applied_profile || fw.wanted_profile || "base"} · 차단 ${(k.block || 0) + (k.quarantine || 0)} · 위협 ${k.threat || 0}`;

    renderDonut(k);
    if (S.follow || !decisions.some((d) => d.request === S.selected)) {
      S.follow = true;
      S.selected = decisions.at(-1)?.request ?? null;
    }
    const sel = decisions.find((d) => d.request === S.selected);
    renderRequests(decisions);
    renderSelected(sel);
    renderTrajectory(decisions);
    renderNetflow(fc);
    renderGovernance(s);
    renderTerminals(s.terminals || []);
    renderEvalModels(s.model_meta);
    renderAuditSummary(s);

    if (sel && sel.request !== S.lastAnimatedReq) {
      S.lastAnimatedReq = sel.request;
      playRuntimeAnimation(sel);
    }
  }

  // ---- 스위스 라이트 토폴로지: 실측 경로 강조 ---------------------------------------------
  function setPath(id, colorClass, flowing = false) {
    const el = $(id);
    if (!el) return;
    el.classList.remove("act-blue", "act-green", "act-amber", "act-red", "flowing");
    const markerMap = { "act-blue": "url(#arrBlue)", "act-green": "url(#arrGreen)", "act-amber": "url(#arrAmber)", "act-red": "url(#arrRed)" };
    if (colorClass) el.classList.add(colorClass);
    void flowing;  // 끝난 요청에 끝없이 흐르는 점선을 붙이지 않는다(진행 중처럼 보이는 연출 금지). 굵기·색으로만 실제 경로를 표시
    if (el.hasAttribute("marker-end")) el.setAttribute("marker-end", markerMap[colorClass] || "url(#arrGray)");
  }

  function clearTopology() {
    for (const id of ["pathTermCore", "pathCoreSdpn", "pathSdpnExt", "pathExtReturn", "pathSdpnInt", "pathSdpnBlk", "pathFwEnforce", "pathNetflow"]) {
      setPath(id, null, false);
    }
    for (const id of ["nodeTerminal", "nodeCore", "nodeSdpn", "nodeExt", "nodeInt", "nodeBlk"]) {
      const el = $(id);
      if (el) el.classList.remove("hi-blue", "hi-green", "hi-amber", "hi-red");
    }
    $("svgExtState").textContent = "IDLE"; $("svgExtState").setAttribute("class", "n-state");
    $("svgIntState").textContent = "IDLE"; $("svgIntState").setAttribute("class", "n-state");
    $("svgBlkState").textContent = "IDLE"; $("svgBlkState").setAttribute("class", "n-state");
    $("shockwave").classList.add("hidden"); $("shockwave").classList.remove("boom");
    $("fwOrb").classList.add("hidden");
  }

  function applyStaticTopology(d) {
    clearTopology();
    if (!d) return;
    const dec = decisionOf(d);
    const blocked = d.action !== "PASS";
    const issue = responseIssue(d);
    const threat = Boolean(issue);
    const mainColor = dec === "RESTRICT_INT" ? "amber" : blocked ? "red" : d.route === "int-ai" ? "green" : "blue";

    $("nodeTerminal").classList.add(dec === "QUARANTINE" ? "hi-red" : `hi-${mainColor}`);
    setPath("pathTermCore", `act-${mainColor}`, false);
    $("nodeCore").classList.add(`hi-${mainColor}`);
    setPath("pathNetflow", "act-blue", false);

    if (d.trust_before != null || d.decision) {
      setPath("pathCoreSdpn", `act-${mainColor}`, false);
      $("nodeSdpn").classList.add(`hi-${mainColor}`);
    }
    if (d.route === "ext-ai" && !blocked) {
      setPath("pathSdpnExt", "act-blue", true);
      setPath("pathExtReturn", "act-green", true);
      $("nodeExt").classList.add("hi-blue");
      $("svgExtState").textContent = "ACTIVE · PASS"; $("svgExtState").setAttribute("class", "n-state n-blue");
    } else if (d.route === "ext-ai" && threat) {
      setPath("pathSdpnExt", "act-blue", false);
      setPath("pathExtReturn", "act-red", true);
      $("nodeExt").classList.add("hi-red");
      $("svgExtState").textContent = `${issue.kind === "threat" ? "THREAT" : "INTEGRITY"} · ${issue.codes[0]}`; $("svgExtState").setAttribute("class", "n-state n-red");
      setPath("pathSdpnBlk", "act-red", false);
      $("nodeBlk").classList.add("hi-red");
      $("svgBlkState").textContent = "BLOCKED"; $("svgBlkState").setAttribute("class", "n-state n-red");
    } else if (d.route === "int-ai" && !blocked) {
      const cls = dec === "RESTRICT_INT" ? "amber" : "green";
      setPath("pathSdpnInt", `act-${cls}`, true);
      $("nodeInt").classList.add(`hi-${cls}`);
      $("svgIntState").textContent = dec === "RESTRICT_INT" ? "RESTRICT · ACTIVE" : "ACTIVE · S-INT";
      $("svgIntState").setAttribute("class", `n-state ${dec === "RESTRICT_INT" ? "n-amber" : "n-em"}`);
      $("svgExtState").textContent = "BLOCKED";
    } else if (blocked) {
      setPath("pathSdpnBlk", "act-red", true);
      $("nodeBlk").classList.add("hi-red");
      $("svgBlkState").textContent = dec === "QUARANTINE" ? "QUARANTINED" : `BLOCK · ${(d.codes || [])[0] || ""}`;
      $("svgBlkState").setAttribute("class", "n-state n-red");
      $("svgExtState").textContent = "BLOCKED";
      if (dec === "QUARANTINE") setPath("pathFwEnforce", "act-red", true);
    }
  }

  // 실측 결과 표시: 끝난 요청을 고정 시간 애니메이션으로 다시 연출하지 않는다. core 가 기록한 실제 경로·결정과
  // 파이프라인이 perf_counter 로 잰 단계 시간만 보인다(움직임은 새 결정 행이 도착했을 때 한 번 바뀌는 강조뿐).
  const STAGE_KO = { auth: "인증", posture: "단말", format: "형식", dlp: "DLP", certificate: "확인서", send: "송신", import: "반입", deliver: "전달", record: "기록" };

  function measuredSummary(d) {
    const stages = (d.stages || []).filter((s) => s.result !== "not_reached" && Number(s.latency_ms) > 0);
    const top = stages.slice().sort((a, b) => Number(b.latency_ms) - Number(a.latency_ms)).slice(0, 2)
      .map((s) => `${STAGE_KO[s.stage] || s.stage} ${fmt(s.latency_ms, 1)} ms`);
    return `실측 · 총 ${fmt(d.latency_ms, 1)} ms${top.length ? ` (${top.join(" · ")})` : ""} · 목적지 ${d.route || "없음(차단)"}`;
  }

  function playRuntimeAnimation(d) {
    if (!d) return;
    S.animId += 1;
    $("packetOrb").classList.add("hidden");
    $("fwOrb").classList.add("hidden");
    applyStaticTopology(d);
    $("animStatus").textContent = measuredSummary(d);
  }

  // ---- 선택 요청 상세 + Explainable ML 인스펙터 -----------------------------------------
  function renderSelected(d) {
    renderIntegrity(d);
    if (!d) {
      $("requestBadge").textContent = "요청 대기";
      $("animStatus").textContent = "실시간 스트림 대기";
      S.lastAnimatedReq = null;
      return;
    }
    const dec = decisionOf(d);
    const meta = DECISION[dec] || DECISION.BLOCK;
    const blocked = d.action !== "PASS";
    const issue = responseIssue(d);
    const threat = Boolean(issue);

    const chip = $("decision");
    chip.textContent = blocked && dec !== "QUARANTINE" && dec !== "BLOCK" ? `${meta.chip} → ${d.action}` : meta.chip;
    chip.className = "v-code " + (blocked ? (dec === "QUARANTINE" ? "d-qrn" : "d-blk") : meta.cls);
    $("verdictBox").className = "verdict-strip " + (blocked ? "v-blk" : meta.box);
    $("reason").textContent = threat
      ? (issue.kind === "threat"
        ? `외부 응답 위협 탐지(${d.codes.join(", ")}) → 전달 차단, 같은 단말 ML 신뢰도에 즉시 반영`
        : `응답 무결성 실패(${issue.codes.join(", ")}) → 전달 차단, 같은 단말 ML 신뢰도에 즉시 반영`)
      : (d.reason_ko || (dec === "QUARANTINE" ? "격리 단말: core 차단 + n2sf_guard isolate" : "게이트웨이 결정적 판정"));
    $("decisionDetail").textContent = `코드 ${(d.codes || []).join(" · ") || "-"} | TS ${fmt(d.trust_before)} → ${fmt(d.trust_after)} (${LEVEL_KO[d.level_after] || "-"}) | 목적지 ${d.route || "없음"} | ${fmt(d.latency_ms, 1)}ms`;
    $("requestBadge").textContent = `REQ ${d.request || "-"}`;
    $("grade").textContent = d.grade ? `${d.grade} 등급` : "등급 미확인";
    $("inspectorFoot").innerHTML = `Decision: <b>${esc(dec)}</b>${d.rule_row ? ` (${esc(d.rule_row)})` : ""} · ${esc((d.codes || []).join(", ") || d.action)}`;

    $("svgTerminalId").textContent = `단말 ${d.terminal || "-"}`;
    $("svgGradeBadge").textContent = d.grade ? `${d.grade} 등급 · ${(d.codes || [])[0] || d.action}` : d.action;
    $("svgTrustVal").textContent = `TS ${fmt(d.trust_after)} · ML`;
    $("svgRuleTag").textContent = d.rule_row ? `규칙 ${d.rule_row}` : dec;

    const stageMap = {};
    for (const st of d.stages || []) stageMap[st.stage] = st;
    document.querySelectorAll("#stageRail .t9-step").forEach((el) => {
      const st = stageMap[el.dataset.stage];
      el.className = "t9-step";
      const sm = el.querySelector("small");
      if (!st || st.result === "not_reached") {
        sm.textContent = "—";
      } else {
        if (st.result === "pass") el.classList.add(el.dataset.stage === "dlp" && dec === "RESTRICT_INT" ? "st-warn" : "st-pass");
        else if (st.result === "block" || st.result === "error") el.classList.add("st-fail");
        else el.classList.add("st-warn");
        sm.textContent = st.latency_ms ? `${Number(st.latency_ms).toFixed(1)}ms` : st.result;
      }
    });

    document.querySelectorAll("#allocMatrix tr").forEach((tr) => {
      tr.classList.toggle("matched-rule", Boolean(d.rule_row && tr.dataset.rule === d.rule_row));
    });

    renderCandidates(d);
    renderMathInspector(d);
    renderTimeline(d);
  }

  // ---- 응답 무결성: 요청마다 실시간 층(확인서·전송·노드 사전 확인·처리 증거 6단계) ---------------
  function resultCell(r) {
    const cls = r === "pass" ? "ok" : r === "block" ? "bad" : "";
    return `<td class="${cls}">${esc(RESULT_KO[r] || r || "—")}</td>`;
  }

  function renderIntegrity(d) {
    const iv = d && d.integrity;
    $("intReqTag").textContent = d ? `${d.request || "-"}${iv && iv.simulated ? " · 모의" : ""}` : "—";
    if (!iv) {
      const message = !d ? "선택된 요청이 없습니다." : d.integrity === undefined
        ? "무결성 관측 미지원 · 게이트웨이 버전을 확인하세요." : "AI로 보내지 않은 요청";
      $("intLayers").innerHTML = `<tr><td colspan="3" class="empty">${message}</td></tr>`;
      $("intSteps").innerHTML = "";
      return;
    }
    const ev = iv.evidence || {};
    const rows = [
      ["certificate", iv.certificate?.result, iv.certificate?.ref || "-"],
      ["transport", iv.transport?.result, `${iv.channel === "ohttp" ? "OHTTP" : "내부"}${(iv.transport?.codes || []).length ? " · " + iv.transport.codes.join(", ") : ""}`],
      ["precheck", iv.precheck?.result, (iv.precheck?.codes || []).join(", ") || "-"],
      ["evidence", ev.result, `${ev.steps_passed ?? 0}/${ev.steps_total ?? 6}${ev.code ? " · " + ev.code : ""}${ev.model_id ? " · " + ev.model_id : ""}`],
    ];
    $("intLayers").innerHTML = rows.map(([k, r, c]) => `<tr><td>${esc(LAYER_KO[k])}</td>${resultCell(r)}<td class="mono">${esc(c)}</td></tr>`).join("");
    const passed = ev.steps_passed ?? 0;
    $("intSteps").innerHTML = EVIDENCE_STEP_KO.map((name, i) => {
      const n = i + 1;
      const st = ev.result === "not_reached" || ev.result === "skipped" ? "" : n <= passed ? "s-ok" : n === ev.failed_step ? "s-bad" : "";
      return `<span class="int-step ${st}"><b>${n}</b>${esc(name)}</span>`;
    }).join("");
  }

  // ---- DeepProve 사후 표본 감사: 집계만(표본별 열람은 감사자 화면) -----------------------------
  function renderAuditSummary(s) {
    const counts = (s.integrity || {}).counts || {};
    const dp = (s.integrity || {}).dp || {};
    const sum = s.dp_audit || {};
    const failed = (counts.transport_fail || 0) + (counts.precheck_fail || 0) + (counts.evidence_fail || 0);
    $("intCountTag").textContent = counts.checked ?? "—";
    $("intCounts").textContent = !s.integrity ? "무결성 관측 미지원" : `${counts.checked || 0}건 · 통과 ${counts.evidence_ok || 0} · 실패 ${failed}`;
    $("intCounts").className = failed ? "bad" : "";
    const state = !s.dp_audit ? "사후 감사 관측 미지원" : !sum.available ? "감사 열쇠 없음" : !sum.enabled ? "꺼짐" : sum.force ? "강제 표본" : "켜짐";
    $("dpAuditLink").classList.toggle("hidden", Boolean(s.test_mode) || !s.dp_audit);
    $("dpState").textContent = `${state}${sum.simulated ? " · 모의" : ""}`;
    $("dpRate").textContent = sum.available ? `${fmt((sum.rate || 0) * 100, 1)}% · ${sum.daily_cap ?? "-"}건` : "—";
    const reg = sum.registry || [];
    $("dpRegistry").textContent = sum.available ? `${sum.registry_active ?? 0}/${reg.length}${reg.length ? " · " + reg.map((r) => r.dp_reg_id + (r.active ? "" : "(대기)")).join(", ") : ""}` : "—";
    $("dpRegistry").className = sum.available && !sum.registry_active ? "bad" : "";
    $("dpSampled").textContent = s.integrity?.dp ? `${dp.sampled || 0} · ${dp.exported || 0}` : "—";
    const ex = Object.entries(dp.excluded_by || {});
    $("dpExcluded").textContent = s.integrity?.dp ? `${dp.excluded || 0}${ex.length ? " · " + ex.map(([k, n]) => `${DP_REASON_KO[k] || k} ${n}`).join(", ") : ""}` : "—";
    const res = Object.entries(dp.results || {});
    $("dpResults").textContent = !s.integrity?.dp ? "—" : res.length ? res.map(([k, n]) => `${k} ${n}`).join(" · ") : "없음";
    $("dpResults").className = res.some(([k]) => k !== "A-OK") ? "bad" : res.length ? "ok" : "";
    const recent = S.events.filter((e) => e.type.startsWith("audit.")).slice(-6).reverse();
    $("dpEvents").innerHTML = recent.length ? recent.map((e) => {
      let text = "";
      if (e.type === "audit.sample") text = `${DP_OUTCOME_KO[e.outcome] || e.outcome}${e.reason ? " · " + (DP_REASON_KO[e.reason] || e.reason) : ""}${e.dp_reg_id ? " · " + e.dp_reg_id : ""}`;
      else if (e.type === "audit.result") text = `${e.code} · ${e.dp_reg_id || "-"} · 신뢰 모드 ${e.trust_mode || "L"}`;
      else if (e.type === "audit.exported") text = e.dp_reg_id || "-";
      else text = e.reason || "";
      return `<div class="event"><time>${timeStr(e.ts)}</time><b>${esc(EVENT_KO[e.type] || e.type)}</b><span>${esc(text)}${e.simulated ? " · 모의" : ""}</span></div>`;
    }).join("") : '<p class="empty">사후 감사 이벤트가 없습니다.</p>';
  }

  function renderMathInspector(d) {
    const term = (S.snap.terminals || []).find((t) => t.terminal === d.terminal);
    const ts = d.trust_after ?? (term ? term.trust : null);
    const tsFlow = d.ts_flow_after ?? (term ? term.ts_flow : null);
    $("combinedScore").textContent = fmt(ts);
    $("kpiTrustVal").textContent = fmt(ts);
    $("flowScore").textContent = fmt(tsFlow);

    if (typeof ts === "number") {
      const pct = `${Math.max(4, Math.min(96, ts * 100)).toFixed(1)}%`;
      const tone = ts >= 0.7 ? "hi" : ts < 0.4 ? "lo" : "";
      $("gaugeNeedle").style.left = pct;
      $("gaugeNeedle").className = `axis-pin ${tone}`;
      $("gaugeCallout").style.left = pct;
      $("gaugeCallout").className = `axis-callout ${tone}`;
      $("kpiTrustDot").className = "sdot " + (ts >= 0.7 ? "sdot-green" : ts < 0.4 ? "sdot-red" : "sdot-amber");
    }

    const rc = d.risk_check || (term && term.risk_check) || { confirmed_violations: 0, confirmed_threshold: 2, c_attempts: 0, c_threshold: 3, high_risk: false };
    $("quState").textContent = rc.high_risk ? "1 (충족)" : "0 (미충족)";
    $("quState").classList.toggle("hot", Boolean(rc.high_risk));
    $("quDetail").textContent = `확정 위반 ${rc.confirmed_violations}/${rc.confirmed_threshold} · C등급 ${rc.c_attempts}/${rc.c_threshold}`;

    const calc = d.calculation_after || d.calculation_before || (term && term.calculation);
    const comb = calc && calc.combined_model;
    if (comb) {
      const sumT = (comb.terms || []).reduce((acc, t) => acc + (t.contribution || 0), 0);
      $("formulaSubst").innerHTML =
        `b=${fmt(comb.bias, 3)}, Σ(wᵢzᵢ)=${sumT >= 0 ? "+" : ""}${fmt(sumT, 3)}, c=${fmt(comb.logit_shift ?? 0, 2)}, T=${fmt(comb.temperature ?? 1, 2)}<br>` +
        `→ z_cal=${fmt(comb.scaled_logit ?? comb.logit, 3)} → p_risk=<b>${fmt(comb.risk_prob, 4)}</b> → <b>TS = ${fmt(comb.trust, 4)}</b>`;
      $("calcFlowSrc").textContent = d.flow_source || (term && term.flow_source) || "netflow";

      const sorted = (comb.terms || []).slice().sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution));
      const maxAbs = Math.max(0.5, ...sorted.map((t) => Math.abs(t.contribution || 0)));
      $("calcTerms").innerHTML = sorted.map((t) => {
        const wPct = Math.min(50, (Math.abs(t.contribution || 0) / maxAbs) * 50).toFixed(1);
        const pos = (t.contribution || 0) >= 0;
        return `<tr><td>${esc(t.label)}<small>${t.group === "flow" ? "NetFlow" : "Gateway"}</small></td>` +
          `<td class="r">${fmt(t.raw, 2)}</td>` +
          `<td class="r">${t.z_score >= 0 ? "+" : ""}${fmt(t.z_score, 2)}</td>` +
          `<td class="r">${t.weight >= 0 ? "+" : ""}${fmt(t.weight, 2)}</td>` +
          `<td><div class="delta-bar-track"><div class="delta-bar-fill ${pos ? "dbf-pos" : "dbf-neg"}" style="width:${wPct}%"></div></div></td>` +
          `<td class="r ${t.contribution > 0.05 ? "c-pos" : t.contribution < -0.05 ? "c-neg" : ""}">${t.contribution >= 0 ? "+" : ""}${fmt(t.contribution, 2)}</td></tr>`;
      }).join("");
    }
  }

  function renderDonut(k) {
    const parts = [["#2563eb", k.ext || 0], ["#16a34a", k.int || 0], ["#d97706", k.hold || 0], ["#dc2626", (k.block || 0) + (k.quarantine || 0)]];
    $("legExt").textContent = k.ext || 0;
    $("legInt").textContent = k.int || 0;
    $("legHold").textContent = k.hold || 0;
    $("legBlk").textContent = (k.block || 0) + (k.quarantine || 0);
    const total = parts.reduce((a, p) => a + p[1], 0);
    const r = 38, c = 2 * Math.PI * r;
    let off = 0, arcs = "";
    for (const [color, n] of parts) {
      if (!n || !total) continue;
      const len = (n / total) * c;
      arcs += `<circle r="${r}" cx="50" cy="50" fill="none" stroke="${color}" stroke-width="11" stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-off}" transform="rotate(-90 50 50)"/>`;
      off += len;
    }
    $("liveDonut").innerHTML = `<svg viewBox="0 0 100 100" width="96" height="96"><circle r="${r}" cx="50" cy="50" fill="none" stroke="#eef2f6" stroke-width="11"/>${arcs}` +
      `<text x="50" y="48" text-anchor="middle" font-size="16" font-weight="800" fill="#0f172a" font-family="ui-monospace,monospace">${total}</text>` +
      `<text x="50" y="61" text-anchor="middle" font-size="8.5" fill="#64748b">TOTAL</text></svg>`;
  }

  function renderRequests(decisions) {
    const rows = decisions.slice().reverse();
    // 분할 시연은 요청 추적 탭이 숨겨져 있어 무결성 패널에서 같은 요청을 선택한다.
    if (workbench) {
      const picker = $("wbRequest");
      if (picker.options.length !== rows.length + 1 || rows.some((d, i) => picker.options[i + 1].value !== d.request)) {
        picker.options.length = 1;
        for (const d of rows) {
          const item = document.createElement("option");
          item.value = d.request;
          item.textContent = `${timeStr(d.ts)} · ${d.request} · ${d.action}`;
          picker.add(item);
        }
      }
      picker.disabled = !rows.length;
      picker.value = S.follow ? "" : S.selected;
    }
    const list = $("requestList");
    if (!decisions.length) { list.innerHTML = '<p class="empty">아직 요청이 없습니다.</p>'; return; }
    list.innerHTML = rows.map((d) => {
      const dec = decisionOf(d);
      const chip = d.action === "PASS" ? ((DECISION[dec] || {}).chip || dec) : `${d.action} · ${(d.codes || [])[0] || ""}`;
      return `<button class="request-item${d.request === S.selected ? " selected" : ""}" data-req="${esc(d.request)}" type="button">` +
        `${esc(chip)} · ${esc(d.grade || "-")}` +
        `<small>${timeStr(d.ts)} · ${esc(d.route || "차단")} · TS ${fmt(d.trust_after)}</small></button>`;
    }).join("");
  }

  function renderCandidates(d) {
    const rows = d.candidates || [];
    $("candidates").innerHTML = rows.length ? rows.map((c) =>
      `<tr><td><b>${esc(c.id)}</b>${c.requested ? " (요청)" : ""}</td><td>${esc(c.zone)}</td>` +
      `<td class="${c.eligible ? "ok" : "bad"}">${c.eligible ? "적격" : "제외"}</td><td>${esc((c.exclusions || []).join(", ") || "-")}</td>` +
      `<td>${c.selected ? (d.action === "PASS" ? '<span class="ok">선택</span>' : '<span class="bad">차단</span>') : "-"}</td></tr>`).join("")
      : '<tr><td colspan="5" class="empty">라우팅 전 차단(격리·인증·형식)</td></tr>';
  }

  function renderNetflow(fc) {
    $("nfBadge").textContent = fc.active ? `UDP ${fc.listen}` : "NetFlow Collector";
    $("nfStats").textContent = `수집 ${fc.flows_collected || 0}건 · UDP ${fc.udp_datagrams || 0}pkt · ${fc.bytes_observed || 0} B`;
    const rows = (fc.recent_flows || []).slice().reverse().slice(0, 15);
    $("netflowRows").innerHTML = rows.length ? rows.map((r) =>
      `<tr><td class="mono">${timeStr(r.ts)}</td><td class="mono">${esc(r.src_ip)}:${r.src_port} → ${esc(r.dst_ip)}:${r.dst_port}</td>` +
      `<td class="mono">${esc(r.proto)}</td><td class="mono">${r.src_bytes} / ${r.dst_bytes}</td><td class="mono">${fmt(r.duration_ms, 1)}</td>` +
      `<td class="mono ${r.action === "PASS" ? "ok" : "bad"}">${esc(r.tcp_flags)}</td></tr>`).join("")
      : '<tr><td colspan="6" class="empty">수집된 NetFlow 레코드가 없습니다.</td></tr>';
  }

  function renderTimeline(d) {
    const evs = S.events.filter((e) => e.request === d.request || (!e.request && e.terminal === d.terminal && e.ts >= d.ts - 3 && e.ts <= d.ts + 3));
    $("timeline").innerHTML = evs.length ? evs.map((e) => {
      let text = "";
      if (e.type === "score.calculated") text = `TS ${fmt(e.trust)} · logit ${fmt(e.logit, 3)} · ${e.flow_source || ""}`;
      else if (e.type === "route.decided") text = `${e.decision_ko || e.decision}${e.rule_row ? " [" + e.rule_row + "]" : ""}${e.code ? " · " + e.code : ""}`;
      else if (e.type === "threat.detected") text = `${(e.codes || []).join(", ")} → TS ${fmt(e.trust_after)}`;
      else if (e.type === "request.completed") text = `${e.action} · ${(e.codes || []).join(", ")} · ${e.route || "-"} · TS ${fmt(e.trust_after)}`;
      else if (e.type === "integrity.failed") text = `${LAYER_KO[e.layer] || e.layer} · ${(e.codes || []).join(", ")}${e.failed_step ? ` · ${e.failed_step}/6 ${EVIDENCE_STEP_KO[e.failed_step - 1] || ""}` : ""}`;
      else text = e.detail || e.action || "";
      return `<div class="event"><time>${timeStr(e.ts)}</time><b>${esc(EVENT_KO[e.type] || e.type)}</b><span>${esc(text)}</span></div>`;
    }).join("") : '<p class="empty">이벤트가 없습니다.</p>';
  }

  function renderTrajectory(decisions) {
    const pts = decisions.slice(-40);
    if (!pts.length) { $("liveTrajectory").innerHTML = '<p class="empty">아직 요청이 없습니다.</p>'; return; }
    const W = 540, H = 132, L = 34, R = 10, T = 10, B = 20;
    const x = (i) => L + (pts.length === 1 ? (W - L - R) / 2 : (i * (W - L - R)) / (pts.length - 1));
    const y = (v) => T + (1 - Math.max(0, Math.min(1, v))) * (H - T - B);
    const th = (v, color, text) => `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="${color}" stroke-dasharray="3 3"/><text x="${L - 5}" y="${y(v) + 3}" font-size="9" text-anchor="end" fill="${color}" font-family="ui-monospace,monospace">${text}</text>`;
    const color = (d) => (d.action !== "PASS" ? "#dc2626" : d.decision === "RESTRICT_INT" ? "#d97706" : d.route === "int-ai" ? "#16a34a" : "#2563eb");
    const line = pts.map((d, i) => `${i ? "L" : "M"}${x(i)},${y(d.trust_after ?? 0)}`).join(" ");
    const dots = pts.map((d, i) => `<circle data-dot-req="${esc(d.request)}" cx="${x(i)}" cy="${y(d.trust_after ?? 0)}" r="${d.request === S.selected ? 5.5 : 3.8}" fill="${color(d)}" stroke="#fff" stroke-width="1.5" style="cursor:pointer"><title>${esc(d.request)} · TS ${fmt(d.trust_after)}</title></circle>`).join("");
    $("liveTrajectory").innerHTML = `<svg viewBox="0 0 ${W} ${H}">` +
      `<rect x="${L}" y="${y(1)}" width="${W - L - R}" height="${y(0.7) - y(1)}" fill="#f0fdf4"/>` +
      `<rect x="${L}" y="${y(0.7)}" width="${W - L - R}" height="${y(0.4) - y(0.7)}" fill="#fffbeb"/>` +
      `<rect x="${L}" y="${y(0.4)}" width="${W - L - R}" height="${y(0) - y(0.4)}" fill="#fef2f2"/>` +
      th(S.snap.theta_1, "#16a34a", "θ1") + th(S.snap.theta_2, "#dc2626", "θ2") +
      `<path d="${line}" fill="none" stroke="#64748b" stroke-width="1.5"/>${dots}</svg>`;
  }

  function renderGovernance(s) {
    const g = s.governance || { quarantined: [] };
    const fw = g.n2sf_guard || {};
    const iso = fw.wanted_profile === "isolate" || fw.applied_profile === "isolate";
    $("fwPanel").classList.toggle("isolated", iso);
    $("fwProfileText").textContent = `${fw.table || "inet n2sf_term"} · ${fw.applied_profile || fw.wanted_profile || "base"} (${fw.applied_profile_id || (iso ? "TP-ISO-1" : "TP-LAB-1")})`;
    $("fwSyncPill").textContent = fw.synced ? "동기화됨" : fw.linked ? "지시 전파됨" : "core 집행";
    $("fwMetaText").textContent = `집행기: ${fw.enforcer || "nft"} · 규칙 해시: ${fw.profile_sha256 || "—"}`;
    $("quarantineCount").textContent = `${(g.quarantined || []).length}건`;
    $("extHold").textContent = g.ext_hold ? `보류 중(${g.ext_hold.by})` : "없음";

    $("quarantineList").innerHTML = (g.quarantined || []).map((q) =>
      `<div class="q-item"><b>격리 단말 ${esc(q.terminal)}</b> · ${timeStr(q.since)} · 해제 요청: ${q.resume_request ? esc(q.resume_request.by) : "없음"}` +
      `<div class="admin-controls"><button class="btn-outline" data-gov="request_resume" data-term="${esc(q.terminal)}" data-who="A" type="button">관리자 A 해제 요청</button>` +
      `<button class="btn-primary" data-gov="approve_resume" data-term="${esc(q.terminal)}" data-who="B" type="button">관리자 B 승인</button></div></div>`).join("");
    $("extBox").innerHTML = g.ext_hold ? `<div class="ext-box"><b>외부 목적지 보류</b> · ${esc(g.ext_hold.by)}` +
      `<div class="admin-controls"><button class="btn-outline" data-gov="request_ext_resume" data-who="A" type="button">관리자 A 재개 요청</button>` +
      `<button class="btn-primary" data-gov="approve_ext_resume" data-who="B" type="button">관리자 B 승인</button></div></div>` : "";
  }

  function renderTerminals(terms) {
    $("terminals").innerHTML = terms.length ? terms.map((t) =>
      `<tr class="term-row${t.quarantined ? " q" : ""}"><td class="mono">${esc(t.terminal)}</td><td class="r mono"><b>${fmt(t.trust)}</b></td><td class="r mono">${fmt(t.ts_flow)}</td>` +
      `<td><span class="st-txt ${t.quarantined || t.level === "low" ? "st-fail" : t.level === "mid" ? "st-warn" : "st-ok"}">● ${t.quarantined ? "격리" : esc(LEVEL_KO[t.level])}</span></td>` +
      `<td class="mono">${esc(t.flow_source || "netflow")}</td><td><b>${esc(t.grade_hwm)}</b></td><td class="r mono">${t.requests}</td>` +
      `<td class="r mono">${t.counters.label_mismatches}</td><td class="r mono">${t.counters.policy_risk}</td><td class="r mono">${t.counters.path_downgrade}</td>` +
      `<td class="r mono">${t.counters.inbound_fail}</td><td class="r mono">${t.counters.egress_bytes}</td>` +
      `<td>${t.quarantined ? "-" : `<button class="btn-outline" data-gov="quarantine" data-term="${esc(t.terminal)}" data-who="A" type="button">격리</button>`}</td></tr>`).join("")
      : '<tr><td colspan="13" class="empty">아직 관측된 단말이 없습니다.</td></tr>';
  }

  // ---- 정량 평가 차트 (스위스 라이트) ---------------------------------------------------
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
    const W = 520, H = 185, L = 28, R = 12, T = 26, B = 26;
    const plotW = W - L - R, plotH = H - T - B;
    const grpW = plotW / metrics.length;
    const bars = metrics.map((m, i) => {
      const gx = L + i * grpW + 10;
      const vals = [
        { v: ml[m.k] || 0, c: "#2563eb", name: "ML 결합" },
        { v: hu[m.k] || 0, c: "#0f766e", name: "휴리스틱" },
        { v: fl[m.k] || 0, c: "#94a3b8", name: "흐름단독" },
      ];
      return vals.map((b, j) => {
        const bh = Math.max(2, b.v * plotH);
        const bx = gx + j * 21;
        const by = T + plotH - bh;
        return `<rect x="${bx}" y="${by}" width="17" height="${bh}" rx="2" fill="${b.c}"><title>${m.label} (${b.name}): ${(b.v * 100).toFixed(1)}%</title></rect>` +
          `<text x="${bx + 8.5}" y="${by - 4}" text-anchor="middle" font-size="8.5" fill="#475569" font-family="ui-monospace,monospace">${(b.v * 100).toFixed(0)}</text>`;
      }).join("") + `<text x="${gx + 29}" y="${H - 7}" text-anchor="middle" font-size="10" fill="#334155">${m.label}</text>`;
    }).join("");

    $("evalCompareChart").innerHTML = `<svg viewBox="0 0 ${W} ${H}">` +
      `<text x="${L}" y="13" font-size="10" fill="#2563eb" font-weight="700">■ ML 결합(14종)</text>` +
      `<text x="${L + 112}" y="13" font-size="10" fill="#0f766e" font-weight="700">■ 기존 휴리스틱</text>` +
      `<text x="${L + 216}" y="13" font-size="10" fill="#64748b" font-weight="700">■ NetFlow 단독(8종)</text>` +
      `<line x1="${L}" x2="${W - R}" y1="${T + plotH}" y2="${T + plotH}" stroke="#cbd5e1"/>${bars}</svg>`;

    const cm = ml.confusion_matrix || {};
    $("evalConfusion").innerHTML =
      `<div class="cm-cell"><span>True Positive</span><b class="ok">${cm.tp ?? 0}</b></div>` +
      `<div class="cm-cell"><span>True Negative</span><b class="ok">${cm.tn ?? 0}</b></div>` +
      `<div class="cm-cell"><span>False Positive (FPR ${((ml.fpr || 0) * 100).toFixed(1)}%)</span><b style="color:#d97706">${cm.fp ?? 0}</b></div>` +
      `<div class="cm-cell"><span>False Negative (우회 한계)</span><b class="bad">${cm.fn ?? 0}</b></div>`;
  }

  // ---- OIDC 인증 & 게이트웨이 통합 조회 --------------------------------------------------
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
        $("sideAuth").textContent = data.sub;
        return true;
      }
      tag.textContent = "실패";
      return false;
    } catch (_) { return false; }
  }

  async function loadDemoTokens(silent = false) {
    try {
      const r = await fetch("api/demo-tokens", { cache: "no-store" });
      if (!r.ok) { if (!silent) toast("시연 OIDC 토큰 자동 연동 불가(수동 JWT 입력)."); return false; }
      const data = await r.json();
      const t = data.tokens || {};
      if (t["admin-author"]) $("tokenA").value = t["admin-author"]; else if (t.admin) $("tokenA").value = t.admin;
      if (t.admin) $("tokenB").value = t.admin;
      await verifyToken("A"); await verifyToken("B");
      if (!silent) toast("실제 서명된 OIDC 관리자 A/B JWT 연동 완료");
      if (S.activeTab === "gateway" || S.activeTab === "eval") loadGatewayUnified();
      return true;
    } catch (_) { return false; }
  }

  async function gov(action, who, terminal) {
    let tok = getToken(who);
    if (!tok) {
      const ok = await loadDemoTokens(true);
      tok = getToken(who);
      if (!ok || !tok) { toast("OIDC 관리자 JWT 인증이 필요합니다."); return; }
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
    } catch (err) { toast(`거부됨: ${err.message}`); }
  }

  async function authJson(path) {
    const tok = getToken("B") || getToken("A");
    if (!tok) return null;
    const r = await fetch(path, { headers: { Authorization: `Bearer ${tok}` }, cache: "no-store" });
    return r.ok ? r.json() : null;
  }

  async function loadGatewayUnified() {
    if (!getToken("B") && !getToken("A")) return;
    S.gwLoaded = true;
    $("gwAuthBanner").classList.add("hidden");
    const [pol, recs, terms, audit, rules, ohttp, exps] = await Promise.all([
      authJson("/admin/policy"), authJson("/admin/records?limit=15"), authJson("/admin/terminals"),
      authJson("/admin/audit?limit=15"), authJson("/admin/pathmon/rules"), authJson("/admin/pathmon/ohttp"), authJson("/admin/experiments"),
    ]);
    if (pol) {
      $("gwPolicyVer").textContent = pol.policy_version || "—";
      $("gwPolicySub").textContent = `발행 #${pol.issue ?? "-"} · 범위표 ${pol.scope_version || "-"}`;
      $("gwRelayMode").textContent = (pol.transport && pol.transport.mode) || "ohttp";
      $("gwOhttpSub").textContent = `릴레이 ${(pol.transport?.relays || []).length}개 · 키 핀 ${(pol.transport?.key_pins || []).length}건`;
    }
    if (ohttp && ohttp.primary_relay) $("gwOhttpSub").textContent = `주 릴레이 ${ohttp.primary_relay} · 키 핀 ${ohttp.pin_ok === false ? "불일치" : "정상"}`;
    if (terms) {
      const c = terms.counts || {};
      $("gwTermCount").textContent = `${(terms.terminals || []).length}대`;
      $("gwTermSub").textContent = `허용 ${c.allowed || 0} · 격리 ${c.isolated || 0} · 시한초과 ${c.stale || 0}`;
      $("gwTerminals").innerHTML = (terms.terminals || []).length
        ? terms.terminals.map((t) =>
          `<tr><td class="mono">${esc((t.terminal_ref || "").slice(0, 12))}</td><td><span class="st-txt ${t.state === "allowed" ? "st-ok" : t.state === "isolated" ? "st-fail" : "st-warn"}">● ${esc(t.state)}</span></td>` +
          `<td class="mono">${esc(t.enforcer || "-")}</td><td class="mono">${esc(t.applied_profile || t.profile_id || "-")}</td>` +
          `<td class="${t.rules_match ? "ok" : "bad"}">${t.rules_match ? "일치" : "불일치"}</td><td class="mono">${t.age_seconds ?? "-"}</td></tr>`).join("")
        : '<tr><td colspan="6" class="empty">단말 보고가 없습니다.</td></tr>';
    }
    if (recs && recs.records) {
      $("gwRecords").innerHTML = recs.records.length
        ? recs.records.map((r) =>
          `<tr><td class="mono">${timeStr(r.ts)}</td><td class="mono">${esc((r.request_ref || "").slice(0, 12))}</td><td><b>${esc(r.aggregate_grade || "-")}</b></td>` +
          `<td class="mono">${esc(r.dest_id || "-")} · ${esc(r.path_mode || "-")}</td><td class="${r.action === "PASS" ? "ok" : "bad"}">${esc(r.action)} (${esc((r.codes || []).join(","))})</td></tr>`).join("")
        : '<tr><td colspan="5" class="empty">판정 기록이 없습니다.</td></tr>';
    }
    if (rules && rules.rules) {
      $("gwPathRules").innerHTML = rules.rules.map((r) =>
        `<tr><td class="mono">${esc(r.rule_id)}</td><td>${esc(r.name || r.description || r.rule_id)}</td><td class="mono">${r.hits ?? 0}</td>` +
        `<td><span class="st-txt ${(r.hits || 0) > 0 ? "st-warn" : "st-ok"}">● ${(r.hits || 0) > 0 ? "발동 이력" : "정상"}</span></td></tr>`).join("");
    }
    if (audit && audit.trail) {
      const ok = audit.trail.verify && audit.trail.verify.ok;
      $("gwAuditDot").className = "sdot " + (ok ? "sdot-green" : "sdot-red");
      $("gwAuditCount").textContent = `${audit.count ?? 0}건`;
      $("gwAuditSub").textContent = ok ? "HMAC 사슬 일치" : "사슬 불일치";
      $("gwAuditRows").innerHTML = (audit.rows || []).slice(0, 12).map((r) =>
        `<tr><td class="mono">${timeStr(r.ts)}</td><td class="mono">${esc(r.kind)}</td><td class="mono">${esc((r.actor_ref || "-").slice(0, 12))}</td><td>${esc(r.action || r.policy_version || r.request_ref?.slice(0, 12) || "-")}</td></tr>`).join("");
    }
    if (exps && exps.results) renderOhttpExperiments(exps.results);
  }

  function renderOhttpExperiments(res) {
    const box = $("evalOhttpBox");
    const rows = [];
    if (res.fr_tst_05 && Array.isArray(res.fr_tst_05.cases)) {
      for (const c of res.fr_tst_05.cases) {
        const acc = typeof c.accuracy === "number" ? `${(c.accuracy * 100).toFixed(1)}%` : "—";
        const ci = c.ci_95 ? `[${(c.ci_95[0] * 100).toFixed(1)}%, ${(c.ci_95[1] * 100).toFixed(1)}%]` : "";
        rows.push(`<div class="ohttp-row"><div><b>${esc(c.id || c.name)}</b><small>${esc(c.label || c.config || "")}</small></div><div class="r"><b>귀속률 ${acc}</b><small>95% CI ${ci}</small></div></div>`);
      }
    }
    if (rows.length) box.innerHTML = rows.join("");
    else box.innerHTML =
      '<div class="ohttp-row"><div><b>AT01 · 평문 중계 (경로 ①)</b><small>기관 API 키·출발 주소 노출</small></div><span class="st-txt st-fail">● 귀속률 ~100%</span></div>' +
      '<div class="ohttp-row"><div><b>O1 · 현행 확인서 (경로 ③)</b><small>기관 키 서명·세션 연쇄 포함</small></div><span class="st-txt st-warn">● 기관 귀속 가능</span></div>' +
      '<div class="ohttp-row"><div><b>O2 · 외부용 확인서 v2 (제안)</b><small>공용 경계 키 + 커밋먼트 + OHTTP (조건 C1~C4)</small></div><span class="st-txt st-ok">● 우연 수준 1/N</span></div>';
  }

  async function loadSystemHealth() {
    try {
      const r = await fetch("api/system-health", { cache: "no-store" });
      const h = await r.json();
      const fw = (h.sdpn && h.sdpn.n2sf_guard) || {};
      const fc = (h.sdpn && h.sdpn.flow_collector) || {};
      const items = [
        { name: "관리망 Control API (8087)", ok: h.control?.ok, detail: `정책 ${h.control?.policy_version || "-"} · 발행 #${h.control?.issue ?? "-"}` },
        { name: "게이트웨이 Core 파이프라인 (8080/8088)", ok: h.core?.ok, detail: h.core?.ok ? `단말 mTLS ${h.core.detail?.device_mtls ? "필수" : "시험모드"} · 봉인저장소 정상` : `HTTP ${h.core?.status || 0}` },
        { name: "경로 관제 Pathmon (8086)", ok: h.pathmon?.ok, detail: h.pathmon?.ok ? "텔레메트리 · PC01~PC07 정상" : "대기 중" },
        { name: "SDPN 학습 ML 모델", ok: Boolean(h.sdpn?.ok && h.sdpn?.trained), detail: `${h.sdpn?.model_kind || "-"} · L2 로지스틱 회귀` },
        { name: "NetFlow/IPFIX 수집기", ok: Boolean(h.sdpn?.ok), detail: `${fc.mode || "-"} (${fc.listen || "-"}) · 누적 ${fc.flows_collected || 0}건` },
        { name: "단말 방화벽 n2sf_guard", ok: Boolean(fw.linked || h.sdpn?.ok), detail: `${fw.table || "inet n2sf_term"} · 프로필 ${fw.applied_profile || fw.wanted_profile || "base"}` },
        { name: "OIDC 인증 · 관리자 조작 기록 사슬", ok: Boolean(h.control?.audit_chain_ok && h.oidc?.enforced), detail: `역할 ${h.oidc?.admin_role || "n2sf-admin"} · 사슬 ${h.control?.audit_chain_ok ? "OK" : "점검"}` },
      ];
      $("healthList").innerHTML = items.map((it) =>
        `<li class="cl-row"><div><b>${esc(it.name)}</b><small>${esc(it.detail)}</small></div>` +
        `<span class="st-txt ${it.ok ? "st-ok" : "st-fail"}">● ${it.ok ? "정상" : "점검"}</span></li>`).join("");
    } catch (err) {
      $("healthList").innerHTML = `<li class="cl-row"><div><b>헬스 API 오류</b><small>${esc(err.message)}</small></div><span class="st-txt st-fail">● 오류</span></li>`;
    }
  }

  // ---- 탭 · 도크 전환 & 부모(Tauri) 연동 ------------------------------------------------
  function switchTab(tab) {
    if (!["live", "gateway", "eval", "terms", "env"].includes(tab)) return;
    S.activeTab = tab;
    document.querySelectorAll("[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    for (const t of ["live", "gateway", "eval", "terms", "env"]) $(t + "Tab").classList.toggle("hidden", t !== tab);
    if (tab === "gateway" || tab === "eval") {
      if (!getToken("B") && !getToken("A")) loadDemoTokens(true);
      else loadGatewayUnified();
    }
    if (tab === "env") loadSystemHealth();
  }

  function switchDock(dock) {
    S.activeDock = dock;
    document.querySelectorAll(".dtab").forEach((b) => b.classList.toggle("active", b.dataset.dock === dock));
    for (const d of ["trace", "integrity", "netflow", "chart", "gov"]) {
      const id = "dock" + d.charAt(0).toUpperCase() + d.slice(1);
      $(id).classList.toggle("hidden", d !== dock);
    }
  }

  window.addEventListener("message", (ev) => {
    if (ev.data && ev.data.type === "n2sf-switch-tab" && typeof ev.data.tab === "string") {
      switchTab(ev.data.tab);
    }
  });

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
    } else if (b.dataset.gov) gov(b.dataset.gov, b.dataset.who, b.dataset.term);
    else if (b.dataset.tab) switchTab(b.dataset.tab);
    else if (b.dataset.dock) switchDock(b.dataset.dock);
  });

  $("replayBtn").addEventListener("click", () => {
    const ds = (S.snap && S.snap.decisions) || [];
    const sel = ds.find((d) => d.request === S.selected) || ds[ds.length - 1];
    if (!sel) { toast("표시할 요청이 아직 없습니다."); return; }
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
  $("quickOidcBtn").addEventListener("click", () => { switchDock("gov"); loadDemoTokens(false); });
  $("gwConnectBtn").addEventListener("click", () => loadDemoTokens(false));
  $("gwRefreshBtn").addEventListener("click", () => loadGatewayUnified());
  $("verifyTokensBtn").addEventListener("click", async () => {
    const okA = await verifyToken("A"); const okB = await verifyToken("B");
    toast(okA || okB ? "OIDC JWT 서명 및 n2sf-admin 역할 검증 완료" : "유효한 OIDC 관리자 JWT 가 없습니다.");
  });
  $("refreshHealthBtn").addEventListener("click", () => loadSystemHealth());
  $("tmScenarioBtn")?.addEventListener("click", async () => {
    try {
      const r = await fetch("/test/scenario", { method: "POST" });
      const data = await r.json().catch(() => ({}));
      toast(r.ok ? "테스트 모드 7단계 시연 시나리오를 시작했습니다." : (data.message || "이미 실행 중입니다."));
    } catch (err) { toast(`실행 오류: ${err.message}`); }
  });
  $("export").addEventListener("click", () => {
    const blob = new Blob([JSON.stringify({ exported_at: new Date().toISOString(), snapshot: S.snap, events: S.events }, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `custody-n2sf-observation-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  });

  const initialHash = (location.hash || "").replace("#", "");
  if (workbench) $("wbRequest").addEventListener("change", (ev) => {
    S.selected = ev.target.value;
    S.follow = !S.selected;
    render();
  });
  if (["live", "gateway", "eval", "terms", "env"].includes(initialHash)) switchTab(initialHash);

  loadDemoTokens(true);
  loadSystemHealth();
  renderOhttpExperiments({});
  startStream();
})();
