"use strict";
// N2SF 하이브리드 AI 게이트웨이 관제(SDPN). control 의 /sdpn/api 를 1초마다 끌어와 그린다. 원문은 오지 않는다.
(() => {
  const $ = (id) => document.getElementById(id);
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const fmt = (n, d = 2) => (typeof n === "number" ? n.toFixed(d) : "—");
  const time = (ts) => new Date(ts * 1000).toLocaleTimeString("ko-KR", { hour12: false });
  const S = { snap: null, events: [], lastSeq: 0, selected: null, follow: true, failures: 0 };

  const DECISION = {
    ALLOW_EXT: { chip: "ALLOW · EXT", cls: "d-ext", box: "" },
    ALLOW_INT: { chip: "ALLOW · INT", cls: "d-int", box: "v-int" },
    RESTRICT_INT: { chip: "RESTRICT", cls: "d-rst", box: "v-rst" },
    HOLD: { chip: "HOLD", cls: "d-rst", box: "v-rst" },
    BLOCK: { chip: "BLOCK", cls: "d-blk", box: "v-blk" },
    QUARANTINE: { chip: "QUARANTINE", cls: "d-qrn", box: "v-blk" },
  };
  const LEVEL_KO = { high: "높음(θ1 이상)", mid: "중간(Restrict)", low: "낮음(θ2 미만)" };
  const EVENT_KO = {
    "score.calculated": "신뢰도 계산", "route.decided": "라우팅 결정", "enforcement.requested": "집행 요청",
    "threat.detected": "응답 위협 탐지", "request.completed": "처리 완료", "destination.suspended": "외부 목적지 정지",
    "governance.updated": "운영 조치",
  };

  function toast(msg) {
    const t = $("toast");
    t.textContent = msg;
    t.classList.remove("hidden");
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => t.classList.add("hidden"), 3200);
  }

  async function poll() {
    try {
      const r = await fetch(`api/snapshot?since=${S.lastSeq}`, { cache: "no-store" });
      const data = await r.json();
      if (!r.ok || data.enabled === false) throw new Error(data.enabled === false ? "SDPN 이 꺼져 있다(N2SF_SDPN=0)" : `HTTP ${r.status}`);
      S.failures = 0;
      S.snap = data;
      if (data.last_seq < S.lastSeq) { S.events = []; S.lastSeq = 0; } // core 재기동: 처음부터 다시 받는다
      for (const e of data.events || []) S.events.push(e);
      S.events = S.events.slice(-600);
      S.lastSeq = data.last_seq ?? S.lastSeq;
      setConnection(true);
      render();
    } catch (err) {
      S.failures += 1;
      setConnection(false, err.message);
    }
  }

  function setConnection(ok, msg) {
    const c = $("connection");
    c.textContent = ok ? "게이트웨이 연결됨" : "연결 끊김";
    c.className = "pill " + (ok ? "pill-live" : "badge-red");
    $("sideDot").style.background = ok ? "var(--green)" : "var(--red)";
    const e = $("error");
    if (ok || S.failures < 2) e.classList.add("hidden");
    else { e.textContent = `게이트웨이 관측 API 에 닿지 못했습니다(${msg}). control·core 컨테이너가 떠 있는지 확인하세요.`; e.classList.remove("hidden"); }
  }

  function render() {
    const s = S.snap;
    $("th1").textContent = s.theta_1; $("th2").textContent = s.theta_2;
    $("modelKind").textContent = s.model_kind; $("modelKind2").textContent = `학습 모델 아님 · ${s.model_kind}`;
    const k = s.kpis;
    $("statRequests").textContent = k.total;
    $("statRoutes").textContent = `${k.ext} / ${k.int}`;
    $("statRestrict").textContent = `Restrict 전환 ${k.restrict}건`;
    $("statBlocked").textContent = k.block + k.hold + k.quarantine;
    $("statThreat").textContent = `응답 위협·반입 실패 ${k.threat}건 · 격리 ${k.quarantine}건`;
    const policyOff = s.ext.policy_status && s.ext.policy_status !== "active";
    const dest = $("statDestination");
    dest.textContent = policyOff ? "SUSPENDED" : s.ext.held ? "HELD" : "ACTIVE";
    dest.classList.toggle("bad", policyOff || s.ext.held);
    $("destStateTag").textContent = policyOff ? "PC02" : s.ext.held ? "SDPN" : "OHTTP";
    $("destStateTag").className = "badge " + (policyOff || s.ext.held ? "badge-red" : "badge-green");
    $("statEnforcement").textContent = policyOff ? "반입 실패로 정책 정지(PC02) · 내부로 전환" : s.ext.held ? "관리자 보류 · O 등급도 내부로" : "정책 active · OHTTP 경로";
    renderDonut(k);
    const decisions = s.decisions || [];
    if (decisions.length && (S.follow || !decisions.find((d) => d.request === S.selected))) S.selected = decisions[decisions.length - 1].request;
    renderRequests(decisions);
    renderSelected(decisions.find((d) => d.request === S.selected));
    renderTrajectory(decisions);
    renderGovernance(s);
    renderTerminals(s.terminals || []);
  }

  function renderDonut(k) {
    const parts = [["#8b7cf6", k.int], ["#52d1a0", k.ext], ["#f5cb5c", k.hold], ["#f27474", k.block + k.quarantine]];
    $("legInt").textContent = k.int; $("legExt").textContent = k.ext; $("legHold").textContent = k.hold; $("legBlk").textContent = k.block + k.quarantine;
    const total = parts.reduce((a, p) => a + p[1], 0);
    const r = 46, c = 2 * Math.PI * r;
    let off = 0, arcs = "";
    for (const [color, n] of parts) {
      if (!n) continue;
      const len = (n / total) * c;
      arcs += `<circle r="${r}" cx="62" cy="62" fill="none" stroke="${color}" stroke-width="16" stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-off}" transform="rotate(-90 62 62)"/>`;
      off += len;
    }
    $("liveDonut").innerHTML = `<svg viewBox="0 0 124 124" width="124" height="124"><circle r="${r}" cx="62" cy="62" fill="none" stroke="#eef2f7" stroke-width="16"/>${arcs}` +
      `<text x="62" y="60" text-anchor="middle" font-size="20" font-weight="800" fill="#171923">${total}</text><text x="62" y="76" text-anchor="middle" font-size="10" fill="#848b99">요청</text></svg>`;
  }

  function label(d) {
    if (d.decision) return d.decision;
    return d.codes.includes("S-QRN") ? "QUARANTINE" : d.action === "PASS" ? "ALLOW_EXT" : "BLOCK";
  }

  function renderRequests(decisions) {
    const list = $("requestList");
    if (!decisions.length) { list.innerHTML = '<p class="empty">아직 요청이 없습니다.</p>'; return; }
    list.innerHTML = decisions.slice().reverse().map((d) => {
      const dec = label(d);
      return `<button class="request-item${d.request === S.selected ? " selected" : ""}" data-req="${esc(d.request)}" type="button">` +
        `${esc(d.action === "PASS" ? (DECISION[dec] || {}).chip || dec : d.action + " · " + (d.codes[0] || ""))} · ${esc(d.grade || "-")}` +
        `<small>${time(d.ts)} · ${esc(d.route || "경로 없음")} · TS ${fmt(d.trust_after)}</small></button>`;
    }).join("");
  }

  function setRoute(id, cls) {
    const el = $(id);
    el.className = "route-row" + (cls ? " " + cls : "");
  }

  function renderSelected(d) {
    if (!d) return;
    const dec = label(d);
    const meta = DECISION[dec] || DECISION.BLOCK;
    const blocked = d.action !== "PASS";
    const chip = $("decision");
    chip.textContent = blocked && dec !== "QUARANTINE" && dec !== "BLOCK" ? `${meta.chip} → ${d.action}` : meta.chip;
    chip.className = "decision " + (blocked ? (dec === "QUARANTINE" ? "d-qrn" : "d-blk") : meta.cls);
    $("verdictBox").className = "verdict " + (blocked ? "v-blk" : meta.box);
    const threat = d.codes.some((c) => ["R-THR", "D-EVI", "D-FNO", "D-DRF", "D-SWP", "D-RPL", "N-RPL", "N-DIG", "T-RES"].includes(c));
    $("reason").textContent = threat ? `외부 응답 위협 탐지(${d.codes.join(", ")}) → 전달 차단, 같은 단말 신뢰도에 반영` : (d.reason_ko || (dec === "QUARANTINE" ? "격리된 단말: 모든 AI 경로 차단" : "게이트웨이 결정적 판정"));
    $("decisionDetail").textContent = `코드 ${d.codes.join(" · ") || "-"} · 신뢰도 ${fmt(d.trust_before)} → ${fmt(d.trust_after)} (${LEVEL_KO[d.level_after] || "-"}) · 요청한 목적지 ${d.requested === "int" ? "내부" : d.requested === "ext" ? "외부" : "-"}`;
    $("requestBadge").textContent = `요청 ${d.request}`;
    $("requestBadge").className = "pill pill-purple";
    $("terminalLabel").textContent = `단말 ${d.terminal}`;
    $("grade").textContent = d.grade ? `${d.grade} 등급` : "등급 미확인";
    setRoute("internalRoute", d.route === "int-ai" && !blocked ? "active-int" : "");
    setRoute("externalRoute", d.route === "ext-ai" && !blocked ? "active" : d.route === "ext-ai" && threat ? "active-block" : "");
    setRoute("holdRoute", blocked ? "active-block" : dec === "RESTRICT_INT" ? "active-warn" : "");
    const steps = $("steps").children;
    const st = [
      "done",
      d.grade ? (d.grade === "C" ? "fail" : "done") : (dec === "QUARANTINE" ? "fail" : ""),
      d.trust_before != null ? "done" : "",
      dec === "RESTRICT_INT" ? "warn" : ["BLOCK", "QUARANTINE", "HOLD"].includes(dec) ? "fail" : d.decision ? "done" : "",
      blocked ? "fail" : "done",
    ];
    for (let i = 0; i < steps.length; i++) steps[i].className = st[i];
    renderCandidates(d);
    renderScores(d);
    renderTimeline(d);
  }

  function renderCandidates(d) {
    const rows = d.candidates || [];
    $("candidates").innerHTML = rows.length ? rows.map((c) =>
      `<tr><td><b>${esc(c.id)}</b>${c.requested ? "<small>단말이 요청</small>" : ""}</td><td>${esc(c.zone)}</td>` +
      `<td class="${c.eligible ? "ok" : "bad"}">${c.eligible ? "적격" : "제외"}</td><td>${esc(c.exclusions.join(", ") || "-")}</td>` +
      `<td>${c.selected ? (d.action === "PASS" ? '<span class="ok">선택·처리</span>' : '<span class="bad">선택·차단</span>') : "-"}</td></tr>`).join("")
      : '<tr><td colspan="5" class="empty">이 요청은 라우팅 전에 막혔습니다(격리·인증·형식).</td></tr>';
  }

  function renderScores(d) {
    const term = (S.snap.terminals || []).find((t) => t.terminal === d.terminal);
    const ev = S.events.filter((e) => e.type === "score.calculated" && e.request === d.request).pop();
    $("flowScore").textContent = term ? fmt(term.ts_flow) : "—";
    $("combinedScore").textContent = fmt(d.trust_after);
    const contrib = (term ? term.contributors : ev ? ev.contributors : []).filter((c) => c.delta < 0);
    $("contributions").innerHTML = contrib.length ? contrib.sort((a, b) => a.delta - b.delta).map((c) =>
      `<div class="contribution"><span>${esc(c.label || c.feature)}</span><div class="bar-bg"><div class="bar" style="width:${Math.min(100, (-c.delta / 0.7) * 100)}%"></div></div><b>${c.delta.toFixed(2)}</b></div>`).join("")
      : '<p class="empty">감점 요인이 없습니다(결합 신뢰 1.00).</p>';
  }

  function renderTimeline(d) {
    const evs = S.events.filter((e) => e.request === d.request || (!e.request && e.terminal === d.terminal && e.ts >= d.ts - 3 && e.ts <= d.ts + 3));
    $("timeline").innerHTML = evs.length ? evs.map((e) => {
      let text = "";
      if (e.type === "score.calculated") text = `TS ${fmt(e.trust)} · ${LEVEL_KO[e.level] || e.level} · 등급 ${e.grade}`;
      else if (e.type === "route.decided") text = `${e.decision_ko || e.decision} · ${e.reason_ko || ""}${e.code ? " · " + e.code : ""}`;
      else if (e.type === "threat.detected") text = `${(e.codes || []).join(", ")}${e.rules && e.rules.length ? " · 규칙 " + e.rules.join(", ") : ""} → TS ${fmt(e.trust_after)}`;
      else if (e.type === "request.completed") text = `${e.action} · ${(e.codes || []).join(", ")} · ${e.route || "경로 없음"} · TS ${fmt(e.trust_after)}`;
      else text = e.detail || e.action || "";
      return `<div class="event"><time>${time(e.ts)}</time><b>${esc(EVENT_KO[e.type] || e.type)}</b><span>${esc(text)}</span></div>`;
    }).join("") : '<p class="empty">이 요청의 이벤트가 없습니다(라우팅 전 차단).</p>';
  }

  function renderTrajectory(decisions) {
    const pts = decisions.slice(-40);
    if (pts.length < 1) return;
    const W = 640, H = 150, L = 34, R = 10, T = 10, B = 22;
    const x = (i) => L + (pts.length === 1 ? (W - L - R) / 2 : (i * (W - L - R)) / (pts.length - 1));
    const y = (v) => T + (1 - v) * (H - T - B);
    const th = (v, color, text) => `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="${color}" stroke-dasharray="4 4"/><text x="${L - 4}" y="${y(v) + 4}" font-size="10" text-anchor="end" fill="${color}">${text}</text>`;
    const color = (d) => (d.action !== "PASS" ? "#e11d48" : d.decision === "RESTRICT_INT" ? "#d97706" : d.route === "int-ai" ? "#0f9f6e" : "#6c5ce7");
    const line = pts.map((d, i) => `${i ? "L" : "M"}${x(i)},${y(d.trust_after ?? 0)}`).join(" ");
    const dots = pts.map((d, i) => `<circle cx="${x(i)}" cy="${y(d.trust_after ?? 0)}" r="${d.request === S.selected ? 5.5 : 4}" fill="${color(d)}" stroke="#fff" stroke-width="1.5"><title>${esc(d.request)} · ${esc(d.decision || d.action)} · TS ${fmt(d.trust_after)}</title></circle>`).join("");
    $("liveTrajectory").innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="신뢰도 추이">` +
      `<rect x="${L}" y="${y(1)}" width="${W - L - R}" height="${y(0.7) - y(1)}" fill="#ecfdf5"/>` +
      `<rect x="${L}" y="${y(0.7)}" width="${W - L - R}" height="${y(0.4) - y(0.7)}" fill="#fffbeb"/>` +
      `<rect x="${L}" y="${y(0.4)}" width="${W - L - R}" height="${y(0) - y(0.4)}" fill="#fef2f2"/>` +
      th(S.snap.theta_1, "#0f9f6e", "θ1") + th(S.snap.theta_2, "#e11d48", "θ2") +
      `<path d="${line}" fill="none" stroke="#94a3b8" stroke-width="1.5"/>${dots}` +
      `<text x="${L}" y="${H - 6}" font-size="10" fill="#848b99">● 외부</text><text x="${L + 50}" y="${H - 6}" font-size="10" fill="#0f9f6e">● 내부</text>` +
      `<text x="${L + 100}" y="${H - 6}" font-size="10" fill="#d97706">● Restrict</text><text x="${L + 170}" y="${H - 6}" font-size="10" fill="#e11d48">● 차단·격리</text></svg>`;
    $("liveTrajHint").textContent = `최근 ${pts.length}건 · 초록 = 허용, 노랑 = Restrict, 빨강 = 격리 구간`;
  }

  function renderGovernance(s) {
    const g = s.governance;
    $("quarantineCount").textContent = `${g.quarantined.length}건`;
    $("extHold").textContent = g.ext_hold ? `보류 중(${g.ext_hold.by})` : "없음";
    const badge = $("enforcementBadge");
    badge.textContent = g.quarantined.length ? "격리 집행 중" : g.ext_hold ? "외부 보류" : "정상";
    badge.className = "pill " + (g.quarantined.length || g.ext_hold ? "badge-red" : "pill-live");
    $("quarantineList").innerHTML = g.quarantined.map((q) =>
      `<div class="q-item"><b>격리 단말 ${esc(q.terminal)}</b> · ${esc(q.reason === "ADMIN" ? "관리자 격리" : "신뢰도 θ2 미만 + 위험 확인")} · ${time(q.since)}` +
      `<br>해제 요청: ${q.resume_request ? esc(q.resume_request.by) + " (" + time(q.resume_request.at) + ")" : "없음"}` +
      `<div class="admin-controls"><button class="btn-outline" data-gov="request_resume" data-term="${esc(q.terminal)}" data-who="A" type="button">관리자 A · 해제 요청</button>` +
      `<button class="btn-primary" data-gov="approve_resume" data-term="${esc(q.terminal)}" data-who="B" type="button">관리자 B · 승인</button></div></div>`).join("");
    $("extBox").innerHTML = g.ext_hold ? `<div class="ext-box"><b>외부 목적지 보류</b> · ${esc(g.ext_hold.by)} · ${time(g.ext_hold.at)}<br>재개 요청: ${g.ext_resume_request ? esc(g.ext_resume_request.by) : "없음"}` +
      `<div class="admin-controls"><button class="btn-outline" data-gov="request_ext_resume" data-who="A" type="button">관리자 A · 재개 요청</button>` +
      `<button class="btn-primary" data-gov="approve_ext_resume" data-who="B" type="button">관리자 B · 승인</button></div></div>` : "";
  }

  function renderTerminals(terms) {
    $("terminals").innerHTML = terms.length ? terms.map((t) =>
      `<tr class="term-row${t.quarantined ? " q" : ""}"><td class="codes">${esc(t.terminal)}</td><td><b>${fmt(t.trust)}</b></td>` +
      `<td><span class="lvl lvl-${t.level}">${t.quarantined ? "격리" : esc(LEVEL_KO[t.level])}</span></td><td>${esc(t.grade_hwm)}</td><td>${t.requests}</td>` +
      `<td>${t.counters.label_mismatches}</td><td>${t.counters.policy_risk}</td><td>${t.counters.path_downgrade}</td>` +
      `<td>${t.counters.inbound_fail}${t.counters.response_threat ? ` (내용 ${t.counters.response_threat})` : ""}</td><td>${t.counters.egress_bytes}</td>` +
      `<td>${t.quarantined ? "-" : `<button class="btn-outline" data-gov="quarantine" data-term="${esc(t.terminal)}" data-who="A" type="button">격리</button>`}</td></tr>`).join("")
      : '<tr><td colspan="11" class="empty">아직 관측한 단말이 없습니다.</td></tr>';
  }

  async function gov(action, who, terminal) {
    const admin = (who === "B" ? $("adminB") : $("adminA")).value.trim();
    try {
      const r = await fetch("api/gov", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action, admin, terminal }) });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error((data.error && (data.error.message || data.error.code)) || `HTTP ${r.status}`);
      toast("처리했습니다: " + action);
      poll();
    } catch (err) {
      toast("거부: " + err.message);
    }
  }

  document.addEventListener("click", (ev) => {
    const b = ev.target.closest("button");
    if (!b) return;
    if (b.dataset.req) { S.selected = b.dataset.req; const ds = (S.snap && S.snap.decisions) || []; S.follow = ds.length && ds[ds.length - 1].request === S.selected; render(); }
    else if (b.dataset.gov) gov(b.dataset.gov, b.dataset.who, b.dataset.term);
    else if (b.dataset.tab) {
      document.querySelectorAll(".nav").forEach((n) => n.classList.toggle("active", n === b));
      for (const t of ["live", "terms", "rules", "scope"]) $(t + "Tab").classList.toggle("hidden", t !== b.dataset.tab);
    }
  });
  $("suspendDest").addEventListener("click", () => gov("suspend_ext", "A"));
  $("resetDemo").addEventListener("click", () => { if (confirm("단말 신뢰도·격리·기록을 모두 지우고 처음부터 시연합니다.")) { S.events = []; S.lastSeq = 0; S.selected = null; S.follow = true; gov("reset", "A"); } });
  $("expertToggle").addEventListener("change", (e) => {
    document.body.classList.toggle("expert-mode", e.target.checked);
    $("lblExpert").classList.toggle("active", e.target.checked);
    $("lblSimple").classList.toggle("active", !e.target.checked);
  });
  $("export").addEventListener("click", () => {
    const blob = new Blob([JSON.stringify({ exported_at: new Date().toISOString(), snapshot: S.snap, events: S.events }, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `sdpn-observation-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  });
  poll();
  setInterval(poll, 1000);
})();
