/* N2SF 실환경 런타임 추적·재생기 — 실시간 화면과 녹화 재생이 같은 코드를 쓴다.
 *
 * 원칙: 화면의 변화는 기록 한 줄(관측 한 건)이 적용될 때만 일어난다. 보간·가짜 이동 애니메이션은 없다.
 * 흐르는 것은 시계(재생 위치)와, 실제로 진행 중인 일의 경과 시간 표시뿐이다.
 * 기록 한 줄 = {i, t(세션 시작부터 ms), wall(epoch ms), src, kind, data}
 *   src: gw-core(관리망 control 로 읽은 gw core SDPN 이벤트·결정), pc-tool(n2sf.ps1 출력), vbox(VirtualBox),
 *        tracker(추적기 연결 상태), app(세션·단계), operator(운영자 메모)
 * 외부 의존 없음(내보낸 HTML 한 파일에서도 그대로 돈다).
 */
(function (global) {
  "use strict";

  const STAGE_KO = { auth: "인증", posture: "단말", format: "형식", dlp: "DLP", certificate: "확인서", send: "송신", import: "반입", deliver: "전달", record: "기록" };
  const DEC_KO = { ALLOW_EXT: "허용(외부)", ALLOW_INT: "허용(내부)", RESTRICT_INT: "Restrict(내부 전환)", BLOCK: "차단", HOLD: "보류", QUARANTINE: "격리" };
  const SRC_KO = { "gw-core": "gw core", "pc-tool": "PC 도구", vbox: "VirtualBox", tracker: "추적기", app: "앱", operator: "운영자" };
  const VMS = ["gw", "relay", "node", "term1", "term2"];
  // 응답 무결성(실시간 층)과 DeepProve 사후 표본 감사(집계)
  const LAYER_KO = { certificate: "확인서", transport: "전송", precheck: "노드 사전 확인", evidence: "처리 증거" };
  const EVIDENCE_STEP_KO = ["증거 존재·형식", "승인 키 서명", "승인 모델", "확인서·본문 결속", "nonce·시한", "응답 해시"];
  const RESULT_KO = { pass: "통과", block: "실패", not_reached: "미도달", skipped: "생략" };
  const INTEGRITY_CODES = ["T-REQ", "T-RES", "T-NET", "B-KEY", "N-SIG", "N-DIG", "N-RPL", "N-EXP", "N-DST", "N-GRD", "D-EVI", "D-FNO", "D-DRF", "D-SWP", "D-RPL"];
  const DP_OUTCOME_KO = { sampled: "표본", not_selected: "비율 밖", excluded: "대상 아님", capped: "하루 상한", off: "감사 꺼짐", error: "오류" };
  const DP_REASON_KO = { no_gen_meta: "생성 메타데이터 없음", not_registered: "미등록 모델", no_tokenizer: "토크나이저 없음", input_not_reproducible: "입력 재현 불가", capacity: "회로 용량 초과" };
  /** 외부 응답 문제: 응답 위협(R-THR, 내용 검사) | 응답 무결성 실패(전송·노드 사전 확인·처리 증거) | null */
  function responseIssue(codes) {
    const bad = (codes || []).filter((c) => INTEGRITY_CODES.includes(c));
    if (bad.length) return { kind: "integrity", ko: "무결성 실패", codes: bad };
    if ((codes || []).includes("R-THR")) return { kind: "threat", ko: "응답 위협", codes: ["R-THR"] };
    return null;
  }
  const stepKo = (n) => (n ? `${n}/6 ${EVIDENCE_STEP_KO[n - 1] || ""}` : "");
  const GAP_MS = 3000;

  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const isNum = (x) => typeof x === "number" && isFinite(x);
  const n2 = (x, d = 2) => (isNum(x) ? x.toFixed(d) : "-");
  function fmtT(ms) {
    if (!isNum(ms) || ms < 0) ms = 0;
    const s = ms / 1000, m = Math.floor(s / 60);
    return `${String(m).padStart(2, "0")}:${(s - m * 60).toFixed(1).padStart(4, "0")}`;
  }
  function fmtMs(ms) {
    if (!isNum(ms)) return "-";
    return ms < 1000 ? `${ms.toFixed(ms < 10 ? 1 : 0)} ms` : `${(ms / 1000).toFixed(2)} s`;
  }
  function fmtWall(wall) {
    if (!isNum(wall)) return "";
    try { return new Date(wall).toLocaleTimeString("ko-KR", { hour12: false }); } catch (_) { return ""; }
  }
  const short = (s, n = 8) => String(s || "").slice(0, n);
  const routeOf = (r) => (r === "ext" ? "ext-ai" : r === "int" ? "int-ai" : r || null);

  /** 실행 중인 PC 도구 명령이 SSH·HTTP 로 닿는 대상(n2sf.ps1 의 명령 정의 그대로) */
  function cmdTargets(args) {
    const a = (args || []).map((x) => String(x).toLowerCase());
    if (a[0] === "sdpn" && a[1] === "ask") return [a[3] || "term1"];
    if (a[0] === "sdpn" && ["on", "off", "state"].includes(a[1])) return ["gw"];
    if (a[0] === "sdpn") return ["control"];
    if (a[0] === "attack") return ["relay", "node"];
    if (["up", "down", "status", "check"].includes(a[0])) return VMS.slice();
    if (a[0] === "token") return ["term1"];
    if (a[0] === "audit") return ["gw"];
    return [];
  }

  // ------------------------------------------------------------------ 상태(기록을 차례로 적용한 결과)
  function newState() {
    return {
      session: null, ended: null, link: null, rtt: null, vms: {}, vboxError: null, baseline: null,
      terms: {}, termMap: {}, sdpn: null, attack: null, audit: [],
      steps: [], curStep: null, cmds: [], curCmd: null, curSend: null, lastSend: null,
      reqs: [], reqById: {}, lastReq: null, log: [], tool: [], trust: {}, restarts: 0, version: 0,
    };
  }

  function addLog(S, r, text, tone, extra) {
    S.log.push(Object.assign({ t: r.t, src: r.src, kind: r.kind, text, tone: tone || "" }, extra || {}));
  }
  function addTrust(S, term, t, v, why) {
    if (!term || !isNum(v)) return;
    const a = S.trust[term] || (S.trust[term] = []);
    if (a.length && a[a.length - 1].t === t && a[a.length - 1].v === v) return;
    a.push({ t, v, why });
  }
  function reqOf(S, id, r) {
    let q = S.reqById[id];
    if (!q) {
      q = { id, t0: r.t, stages: [], codes: [], step: S.curStep ? S.curStep.id : null, send: S.curSend, vm: S.curSend ? S.curSend.vm : null };
      S.reqById[id] = q;
      S.reqs.push(q);
    }
    return q;
  }
  const vmOfTerm = (S, term) => S.termMap[term] || null;
  const toneOfReq = (q) => {
    if (!q) return "";
    const codes = q.codes || [];
    if (q.decision === "QUARANTINE" || codes.includes("S-QRN")) return "red";
    if (q.action && q.action !== "PASS") return "red";
    if (q.decision === "RESTRICT_INT") return "amber";
    if (q.route === "int-ai") return "green";
    if (q.route === "ext-ai") return "blue";
    return "";
  };

  function handleEvent(S, e, r) {
    const term = e.terminal;
    const vm = vmOfTerm(S, term);
    const who = term ? `단말 ${short(term, 8)}${vm ? `(${vm})` : ""}` : "";
    switch (e.type) {
      case "score.calculated": {
        const q = reqOf(S, e.request, r);
        Object.assign(q, { terminal: term, t_score: r.t, gts_score: e.ts, trust_before: e.trust, grade: e.grade, level: e.level, model: e.model_kind, flow_source: e.flow_source, contributors: e.contributors || [] });
        if (vm) q.vm = vm;
        addTrust(S, term, r.t, e.trust, "점수 계산");
        addLog(S, r, `점수 계산 · ${who} · ${e.grade || "?"} 등급 · TS ${n2(e.trust)} (${e.model_kind || "model"} · 흐름 ${e.flow_source || "-"})`, "", { seq: e.seq, req: e.request });
        break;
      }
      case "route.decided": {
        const q = reqOf(S, e.request, r);
        Object.assign(q, { t_route: r.t, decision: e.decision, planned: routeOf(e.route), code: e.code, reason_ko: e.reason_ko, rule_row: e.rule_row });
        addLog(S, r, `배정 · ${who} · ${DEC_KO[e.decision] || e.decision} → ${routeOf(e.route) || "목적지 없음"}${e.code ? ` · ${e.code}` : ""}${e.reason_ko ? ` · ${e.reason_ko}` : ""}`, toneOfReq({ decision: e.decision, route: routeOf(e.route), action: e.decision === "BLOCK" || e.decision === "QUARANTINE" ? "BLOCK" : "PASS" }), { seq: e.seq, req: e.request });
        break;
      }
      case "enforcement.requested": {
        if (e.request) reqOf(S, e.request, r).enforce = e;
        addLog(S, r, `집행 요청 · ${who} · ${e.action} · ${e.enforcer || "-"} → ${e.fw_profile || "-"}${e.admin ? ` · ${e.admin}` : ""}`, "red", { seq: e.seq, req: e.request });
        break;
      }
      case "threat.detected": {
        if (e.request) reqOf(S, e.request, r).threat = e;
        const issue = responseIssue(e.codes);
        addLog(S, r, `${issue ? issue.ko : "응답 위협"} · ${who} · ${(e.codes || []).join(", ")} · TS → ${n2(e.trust_after)}`, "red", { seq: e.seq, req: e.request });
        break;
      }
      case "integrity.failed": {
        if (e.request) reqOf(S, e.request, r).integrityFail = e;
        addLog(S, r, `무결성 실패 · ${who} · ${LAYER_KO[e.layer] || e.layer} · ${(e.codes || []).join(", ")}${e.failed_step ? ` · ${stepKo(e.failed_step)}` : ""}${e.detail ? ` · ${e.detail}` : ""}${e.simulated ? " · 모의" : ""}`, "red", { seq: e.seq, req: e.request });
        break;
      }
      case "audit.sample":
      case "audit.exported":
      case "audit.result":
      case "audit.rejected": {
        S.audit.push(Object.assign({ t: r.t }, e));
        if (S.audit.length > 40) S.audit.shift();
        const sim = e.simulated ? " · 모의" : "";
        if (e.type === "audit.sample") addLog(S, r, `사후 표본 · ${DP_OUTCOME_KO[e.outcome] || e.outcome}${e.reason ? ` · ${DP_REASON_KO[e.reason] || e.reason}` : ""}${e.dp_reg_id ? ` · ${e.dp_reg_id}` : ""}${sim}`, e.outcome === "sampled" ? "blue" : e.outcome === "excluded" || e.outcome === "error" ? "amber" : "", { seq: e.seq });
        else if (e.type === "audit.exported") addLog(S, r, `표본 내보내기 · ${e.dp_reg_id || "-"}${sim}`, "", { seq: e.seq });
        else if (e.type === "audit.result") addLog(S, r, `사후 증명 결과 · ${e.code} · ${e.dp_reg_id || "-"} · 신뢰 모드 ${e.trust_mode || "L"}${sim}`, e.code === "A-OK" ? "green" : "red", { seq: e.seq });
        else addLog(S, r, `증명 결과 거부 · ${e.reason || "-"}${sim}`, "red", { seq: e.seq });
        break;
      }
      case "request.completed": {
        const q = reqOf(S, e.request, r);
        Object.assign(q, { terminal: term, t_done: r.t, gts_done: e.ts, action: e.action, codes: e.codes || [], route: e.route || null, decision: e.decision || q.decision, grade: e.grade || q.grade, trust_before: isNum(e.trust_before) ? e.trust_before : q.trust_before, trust_after: e.trust_after, latency_ms: e.latency_ms, stages: e.stages || [], integrity: e.integrity || q.integrity || null });
        if (vm) q.vm = vm;
        S.lastReq = q;
        addTrust(S, term, r.t, e.trust_after, "요청 완료");
        addLog(S, r, `요청 완료 · ${who} · ${e.action}${(e.codes || []).length ? ` ${e.codes.join(",")}` : ""} · ${e.route || "목적지 없음"} · gw 실측 ${fmtMs(e.latency_ms)} · TS ${n2(e.trust_before)}→${n2(e.trust_after)}`, toneOfReq(q), { seq: e.seq, req: e.request });
        break;
      }
      case "governance.updated":
        addLog(S, r, `관리 조치 · ${e.action}${term ? ` · ${who}` : ""}${e.admin ? ` · ${e.admin}` : ""}${e.auth_mode ? ` (${e.auth_mode})` : ""}${e.detail ? ` · ${e.detail}` : ""}`, e.action === "approve_resume" ? "green" : "amber", { seq: e.seq });
        break;
      case "destination.suspended":
        addLog(S, r, `외부 목적지 정지 · ${e.dest} · ${e.admin || "-"}`, "red", { seq: e.seq });
        break;
      default:
        addLog(S, r, `${e.type}${who ? ` · ${who}` : ""}`, "", { seq: e.seq });
    }
  }

  function apply(S, r) {
    const d = r.data || {};
    S.version++;
    switch (r.kind) {
      case "session.start":
        S.session = Object.assign({ t: r.t, wall0: r.wall - r.t }, d);
        addLog(S, r, `기록 시작 · ${d.label || ""} · ${(d.env && d.env.control_url) || ""}${d.git_head ? ` · 코드 ${d.git_head}` : ""}`, "");
        break;
      case "session.end":
        S.ended = Object.assign({ t: r.t }, d);
        addLog(S, r, `기록 종료 · ${d.records || "-"}줄 · ${fmtT(d.duration_ms)}`, "");
        break;
      case "link":
        S.link = Object.assign({ t: r.t }, d);
        addLog(S, r, d.up ? `control 연결됨 · ${d.url || ""} · ${d.detail || ""} · ${d.rtt_ms} ms` : `control 연결 안 됨 · ${d.url || ""} · ${d.detail || ""}`, d.up ? "green" : "red");
        break;
      case "vm.state":
        for (const v of d.vms || []) S.vms[v.name] = { running: v.running, t: r.t, vbox: v.vbox };
        S.vboxError = d.error || null;
        addLog(S, r, d.error ? `VirtualBox 확인 실패 · ${d.error}` : `VirtualBox 실행 중 · ${(d.vms || []).filter((v) => v.running).map((v) => v.name).join(", ") || "없음"}`, d.error ? "amber" : "");
        break;
      case "sdpn.baseline":
        S.baseline = d;
        S.sdpn = d.state || null;
        setTerms(S, d.terminals, r);
        addLog(S, r, `시작 시점 관측 · SDPN ${d.enabled ? "켜짐" : "꺼짐"} · 이벤트 번호 ${d.last_seq} · 이전 결정 ${d.decisions_before}건(기록 전, 재생하지 않음)`, "");
        break;
      case "sdpn.terminals":
        setTerms(S, d.terminals, r);
        break;
      case "sdpn.state": {
        const prevQ = ((S.sdpn && S.sdpn.quarantined) || []).length;
        S.sdpn = d;
        const q = (d.quarantined || []).length;
        if (q !== prevQ) addLog(S, r, `격리 단말 ${prevQ} → ${q}`, q > prevQ ? "red" : "green");
        break;
      }
      case "sdpn.event":
        handleEvent(S, d, r);
        break;
      case "sdpn.decision": {
        const q = reqOf(S, d.request, r);
        q.row = d;
        if (!q.t_done) Object.assign(q, { t_done: r.t, action: d.action, codes: d.codes || [], route: d.route, decision: d.decision, trust_before: d.trust_before, trust_after: d.trust_after, latency_ms: d.latency_ms, stages: d.stages || [], terminal: d.terminal, grade: d.grade });
        q.reason_ko = q.reason_ko || d.reason_ko;
        q.rule_row = q.rule_row || d.rule_row;
        q.integrity = q.integrity || d.integrity || null;
        if (!q.vm) q.vm = vmOfTerm(S, d.terminal);
        if (!S.lastReq || (S.lastReq.t_done || 0) <= q.t_done) S.lastReq = q;
        break;
      }
      case "sdpn.core_restart":
        S.restarts++;
        addLog(S, r, `gw core 재시작 관측 · 이벤트 번호 ${d.prev_seq} → ${d.now_seq}`, "amber");
        break;
      case "term.map":
        S.termMap[d.terminal] = d.vm;
        for (const q of S.reqs) if (q.terminal === d.terminal && !q.vm) q.vm = d.vm;
        addLog(S, r, `단말 참조값 ${short(d.terminal, 8)} = ${d.vm} (이 VM 의 요청에서 관측)`, "");
        break;
      case "step.start":
        S.curStep = { id: d.step, title: d.title, expect: d.expect, cmds: d.cmds || [], t0: r.t, state: "run" };
        S.steps.push(S.curStep);
        addLog(S, r, `단계 ${d.step} 시작 · ${d.title}`, "blue");
        break;
      case "step.end": {
        const st = S.steps.slice().reverse().find((x) => x.id === d.step && x.state === "run");
        if (st) Object.assign(st, { t1: r.t, ok: d.ok, cancelled: d.cancelled, codes: d.codes, state: d.cancelled ? "cancel" : d.ok ? "ok" : "fail" });
        S.curStep = null;
        addLog(S, r, `단계 ${d.step} ${d.cancelled ? "취소" : d.ok ? "끝(정상)" : "끝(실패)"} · 종료 코드 ${(d.codes || []).join(",")} · ${fmtMs(d.ms)}`, d.ok ? "green" : "red");
        break;
      }
      case "step.refused":
        addLog(S, r, `단계 ${d.step} 실행 거부 · ${d.reason} · ${d.detail || ""}`, "amber");
        break;
      case "step.cancel":
        addLog(S, r, `취소 요청 · ${d.detail || ""}`, "amber");
        break;
      case "cmd.start":
        S.curCmd = { cmd: d.cmd, args: d.args || [], step: d.step, t0: r.t, lines: 0, finally: d.finally };
        S.cmds.push(S.curCmd);
        S.tool.push({ t: r.t, line: `$ ${d.cmd}`, cls: "cmd" });
        break;
      case "cmd.out":
        if (S.curCmd) S.curCmd.lines++;
        S.tool.push({ t: r.t, line: d.line, cls: d.stream === "err" ? "err" : "" });
        if (S.curSend && !S.curSend.t_answer && /^\s*판정 :/.test(d.line || "")) S.curSend.t_answer = r.t;
        break;
      case "cmd.end": {
        const c = S.cmds.slice().reverse().find((x) => x.cmd === d.cmd && x.t1 == null);
        if (c) Object.assign(c, { t1: r.t, code: d.code });
        S.curCmd = null;
        if (S.curSend) { S.curSend.t_end = r.t; S.curSend = null; }
        S.tool.push({ t: r.t, line: `→ 종료 코드 ${d.code} · ${fmtMs(d.ms)}`, cls: d.code === 0 ? "ok" : "bad" });
        break;
      }
      case "term.send":
        S.curSend = { vm: d.vm, ask: d.ask, step: d.step, t0: r.t };
        S.lastSend = S.curSend;
        addLog(S, r, `${d.vm} → gw 질문 ${d.ask} 보냄(SSH 로 단말 컨테이너 실행)`, "blue");
        break;
      case "term.result": {
        const s = S.lastSend;
        if (s && s.vm === d.vm) s.result = d;
        const q = S.reqs.slice().reverse().find((x) => x.vm === d.vm && s && (x.t0 || 0) >= s.t0 - 1);
        if (q) { q.termResult = d; if (s) q.send = s; }
        addLog(S, r, `${d.vm} 단말이 받은 판정 · ${d.action || "?"}${(d.codes || []).length ? ` ${d.codes.join(",")}` : ""} · ${d.decision || "-"} · ${d.dest || "목적지 없음"} · TS ${d.trust == null ? "-" : d.trust}`, toneOfReq({ action: d.action, decision: d.decision, route: d.dest, codes: d.codes }));
        break;
      }
      case "attack.state":
        S.attack = d.on ? d.attack : null;
        addLog(S, r, d.on ? `공격 훅 ${d.attack} 켜짐(실제 VM 컨테이너 훅)` : "공격 훅 모두 꺼짐", d.on ? "red" : "green");
        break;
      case "note":
        addLog(S, r, `메모 · ${d.text}`, "note");
        break;
      default:
        addLog(S, r, `${r.kind}`, "");
    }
  }

  function setTerms(S, list, r) {
    const next = {};
    for (const t of list || []) {
      next[t.terminal] = t;
      addTrust(S, t.terminal, r.t, t.trust, "관제 스냅숏");
    }
    S.terms = next;
  }

  // ------------------------------------------------------------------ 화면 뼈대
  function topoSvg() {
    const box = (id, x, y, w, h, title, sub, cls = "") => `
      <g id="tn-${id}" class="tn ${cls}">
        <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="5"/>
        <text x="${x + 10}" y="${y + 17}" class="tn-title">${esc(title)}</text>
        <text x="${x + w - 8}" y="${y + 17}" class="tn-badge" text-anchor="end" id="bd-${id}"></text>
        <text x="${x + 10}" y="${y + 31}" class="tn-sub" id="sb-${id}">${esc(sub)}</text>
        <text x="${x + 10}" y="${y + h - 9}" class="tn-st" id="st-${id}"></text>
      </g>`;
    const path = (id, d, cls) => `<path id="tp-${id}" class="tp ${cls}" d="${d}"><title id="tt-${id}"></title></path>`;
    return `
    <svg class="trk-svg" viewBox="0 0 820 300" preserveAspectRatio="xMidYMid meet" aria-label="실제 5-VM 토폴로지">
      <g class="tp-ssh">
        ${path("ssh-gw", "M 100 14 V 6 H 395 V 14", "ssh")}
        ${path("ssh-relay", "M 100 14 V 6 H 705 V 70", "ssh")}
        ${path("ssh-node", "M 100 14 V 6 H 812 V 221 H 800", "ssh")}
        ${path("ssh-term1", "M 100 66 V 112", "ssh")}
        ${path("ssh-term2", "M 16 40 H 8 V 237 H 16", "ssh")}
        ${path("pc-ctl", "M 186 44 H 290", "mgmt")}
      </g>
      <g class="tp-data">
        ${path("t1-core", "M 186 143 C 240 143, 240 128, 290 128", "data")}
        ${path("t2-core", "M 186 237 C 244 237, 244 142, 290 142", "data")}
        ${path("core-int", "M 340 166 V 194", "data")}
        ${path("core-blk", "M 450 166 V 194", "data")}
        ${path("core-relay", "M 500 120 C 556 120, 556 101, 610 101", "data")}
        ${path("relay-node", "M 705 132 V 190", "data")}
      </g>
      <rect x="270" y="14" width="250" height="272" rx="7" class="tn-gw-frame" id="gwFrame"/>
      <text x="282" y="279" class="tn-sub">gw VM · 내부망 10.10.1.10 · egress 10.20.1.10:8081</text>
      ${box("pc", 16, 14, 170, 52, "관리 PC", "VirtualBox · NAT SSH 2231~2235", "pc")}
      ${box("term1", 16, 112, 170, 62, "term1", "업무 단말 · 10.10.1.21")}
      ${box("term2", 16, 206, 170, 62, "term2", "업무 단말 · 10.10.1.22")}
      ${box("ctl", 290, 22, 210, 50, "control", "관리망 192.168.60.10:8087", "inner")}
      ${box("core", 290, 96, 210, 70, "core + SDPN", "10.10.1.10:8080 · 판정·배정·기록", "inner")}
      ${box("int", 290, 194, 100, 56, "int-ai", "node_int :8084", "inner")}
      ${box("blk", 400, 194, 100, 56, "차단", "전달하지 않음", "inner")}
      ${box("relay", 610, 70, 190, 62, "relay", "OHTTP 중계 · 10.20.1.20:8082")}
      ${box("node", 610, 190, 190, 62, "외부 AI · ext-ai", "node · 10.30.1.30:8083")}
    </svg>`;
  }

  function skeleton(opts) {
    return `
    <div class="trk-head">
      <span class="trk-mode" data-r="mode">대기</span>
      <span class="trk-file" data-r="file"></span>
      <span class="trk-link" data-r="link"></span>
      <span class="trk-vms" data-r="vms"></span>
      <span class="trk-grow"></span>
      ${opts.standalone ? "" : '<button type="button" class="trk-btn" data-a="live" hidden>실시간 추적으로 돌아가기</button>'}
    </div>
    <div class="trk-body">
      <section class="trk-topo">
        <div class="trk-sec-h"><b>실제 5-VM 경로</b></div>
        ${topoSvg()}
        <div class="trk-now" data-r="now"></div>
      </section>
      <aside class="trk-side">
        <div class="trk-card"><div class="trk-sec-h"><b>단말 신뢰도</b><small>θ1 0.70 · θ2 0.40</small></div><div data-r="terms" class="trk-terms"></div><div data-r="trust" class="trk-trust"></div></div>
        <div class="trk-card"><div class="trk-sec-h"><b>SDPN 상태</b><small data-r="stateAge"></small></div><div data-r="kpis" class="trk-kpis"></div><div data-r="gov" class="trk-gov"></div></div>
        <div class="trk-card"><div class="trk-sec-h"><b>응답 무결성</b><small data-r="integAge"></small></div><div data-r="integ" class="trk-integ"></div></div>
        <div class="trk-card"><div class="trk-sec-h"><b>진행 단계</b><small data-r="stepAge"></small></div><div data-r="step" class="trk-step"></div></div>
      </aside>
    </div>
    <div class="trk-lower">
      <section class="trk-pane"><div class="trk-sec-h"><b>요청별 게이트웨이 처리 시간</b></div><div data-r="wf" class="trk-wf"></div></section>
      <section class="trk-pane"><div class="trk-sec-h"><b>관측 기록</b></div><div data-r="log" class="trk-log"></div></section>
      <section class="trk-pane"><div class="trk-sec-h"><b>PC 도구 출력</b></div><pre data-r="tool" class="trk-tool"></pre></section>
    </div>
    <div class="trk-tl">
      <div class="trk-tl-ctl">
        <button type="button" class="trk-btn" data-a="home" title="처음으로">⏮</button>
        <button type="button" class="trk-btn trk-play" data-a="play" title="재생/멈춤">▶</button>
        <select data-a="speed" title="재생 속도"><option value="0.5">0.5×</option><option value="1" selected>1×</option><option value="2">2×</option><option value="4">4×</option><option value="8">8×</option></select>
        <label class="trk-chk" title="3초 이상 기록이 없는 구간을 건너뜁니다. 표시 시각은 유지됩니다."><input type="checkbox" data-a="gaps" checked> 빈 구간 건너뛰기</label>
        <span class="trk-clock" data-r="clock">00:00.0 / 00:00.0</span>
        <span class="trk-wall" data-r="wall"></span>
        <button type="button" class="trk-btn" data-a="follow" hidden>● 실시간 따라가기</button>
      </div>
      <div class="trk-tl-track" data-r="track">
        <div class="trk-tl-lanes" data-r="lanes"></div>
        <div class="trk-tl-head" data-r="head"></div>
      </div>
    </div>
    <div class="trk-empty" data-r="empty"><b>관측 기록이 아직 없습니다</b></div>`;
  }

  // ------------------------------------------------------------------ 추적기
  function create(root, opts) {
    opts = opts || {};
    root.classList.add("trk-root");
    root.innerHTML = skeleton(opts);
    const R = {};
    root.querySelectorAll("[data-r]").forEach((n) => { R[n.dataset.r] = n; });
    const A = {};
    root.querySelectorAll("[data-a]").forEach((n) => { A[n.dataset.a] = n; });
    const $ = (id) => root.querySelector(`#${id}`);

    const P = {
      mode: "empty", recs: [], idx: 0, S: newState(), t: 0, playing: false, speed: 1, gaps: true, follow: true,
      wall0: null, ended: false, live: null, name: "", painted: -1, lastClock: 0, openReq: null,
    };

    const liveNow = () => (P.wall0 == null ? 0 : Date.now() - P.wall0);
    const lastT = () => (P.recs.length ? P.recs[P.recs.length - 1].t : 0);
    function endT() {
      if (P.mode === "live" && !P.ended) return Math.max(liveNow(), lastT());
      return lastT();
    }
    function applyUpTo(t) {
      while (P.idx < P.recs.length && P.recs[P.idx].t <= t) {
        apply(P.S, P.recs[P.idx]);
        P.idx++;
      }
    }
    function seek(t) {
      t = Math.max(0, Math.min(t, endT()));
      if (t < P.t || P.idx > P.recs.length) { P.S = newState(); P.idx = 0; }
      P.t = t;
      applyUpTo(t);
      paint(true);
    }

    // -------------------------------------------------------------- 그리기
    function setPath(id, cls, title) {
      if (!id) return;
      const el = $(`tp-${id}`);
      if (!el) return;
      const base = el.getAttribute("class").split(" ").filter((c) => ["tp", "ssh", "mgmt", "data"].includes(c));
      el.setAttribute("class", base.concat(cls ? cls.split(" ") : []).join(" "));
      const tt = $(`tt-${id}`);
      if (tt) tt.textContent = title || "";
    }
    function setNode(id, cls, st, badge) {
      const g = $(`tn-${id}`);
      if (!g) return;
      const keep = g.getAttribute("class").split(" ").filter((c) => ["tn", "pc", "inner"].includes(c));
      g.setAttribute("class", keep.concat(cls ? cls.split(" ") : []).join(" "));
      const s = $(`st-${id}`);
      if (s) s.textContent = st || "";
      const b = $(`bd-${id}`);
      if (b) b.textContent = badge || "";
    }

    function paintTopo(S, t) {
      // 1) 연결·VM 실행 상태
      const up = S.link ? S.link.up : null;
      setPath("pc-ctl", up === true ? "on-mgmt" : up === false ? "down" : "", S.link ? `추적기 → control ${S.link.url || ""} · ${S.link.detail || ""} (관측 ${fmtT(S.link.t)})` : "");
      const running = (vm) => (S.vms[vm] ? S.vms[vm].running : null);
      for (const id of ["ssh-gw", "ssh-relay", "ssh-node", "ssh-term1", "ssh-term2"]) setPath(id, "", "");
      for (const id of ["t1-core", "t2-core", "core-int", "core-blk", "core-relay", "relay-node"]) setPath(id, "", "");

      // 2) 지금 실행 중인 PC 도구 명령의 SSH 대상
      const cmd = S.curCmd;
      const targets = cmd ? cmdTargets(cmd.args) : [];
      for (const vm of targets) if (vm !== "control") setPath(`ssh-${vm}`, "on-ssh", `실행 중: n2sf ${cmd.args.join(" ")} (${fmtT(t - cmd.t0)} 경과)`);
      if (targets.includes("control")) setPath("pc-ctl", "on-ssh", `실행 중: n2sf ${cmd.args.join(" ")} → control HTTP`);

      // 3) 요청: 보냄 → 배정(점선) → 완료(실선, 실측)
      const send = S.curSend;
      const inflight = S.reqs.filter((q) => q.t_score != null && q.t_done == null);
      let q = inflight.length ? inflight[inflight.length - 1] : null;
      if (!q) { const L = S.lastReq; q = send ? (L && (L.t0 || 0) >= send.t0 ? L : null) : L; }
      const vmOfQ = (x) => (x && (x.vm || vmOfTerm(S, x.terminal))) || (send && send.vm) || null;
      const qvm = vmOfQ(q) || (send && send.vm);
      // 어느 단말 VM 의 요청인지 관측(term.map·term.send)으로 모르면 단말 쪽 선은 칠하지 않는다
      const termPath = (vm) => (vm === "term2" ? "t2-core" : vm === "term1" ? "t1-core" : null);
      let coreSt = "", coreCls = "", intSt = "", blkSt = "", relaySt = "", nodeSt = "";
      if (send && (!q || q.t_done == null)) {
        setPath(termPath(send.vm), "on-send", `${send.vm} 질문 ${send.ask} 보냄 ${fmtT(send.t0)} · ${fmtMs(t - send.t0)} 경과`);
      }
      if (q) {
        const tone = toneOfReq(q);
        if (q.t_done == null) {
          setPath(termPath(qvm), "on-send", "요청 처리 중(gw core 가 점수 계산을 기록함)");
          coreCls = "busy";
          coreSt = q.decision ? `배정 ${q.decision} → ${q.planned || "없음"} · ${fmtMs(t - (q.t_score || t))}` : `점수 계산 TS ${n2(q.trust_before)} · ${fmtMs(t - (q.t_score || t))}`;
          if (q.planned === "ext-ai") { setPath("core-relay", "planned", "배정만 관측(응답 전)"); setPath("relay-node", "planned", "배정만 관측(응답 전)"); }
          else if (q.planned === "int-ai") setPath("core-int", "planned", "배정만 관측(응답 전)");
          else if (q.decision) setPath("core-blk", "planned", "차단 배정 관측");
        } else {
          const title = `REQ ${q.id} · ${q.action} ${(q.codes || []).join(",")} · gw 실측 ${fmtMs(q.latency_ms)} · 완료 관측 ${fmtT(q.t_done)}`;
          setPath(termPath(qvm), `done ${tone}`, title);
          coreCls = `hi-${tone || "blue"}`;
          coreSt = `${q.decision || "-"} · ${q.action}${(q.codes || []).length ? ` ${q.codes.join(",")}` : ""} · ${fmtMs(q.latency_ms)}`;
          const issue = responseIssue(q.codes);
          if (q.route === "ext-ai") {
            const c = q.action === "PASS" ? "done blue" : "done red";
            setPath("core-relay", c, title);
            setPath("relay-node", c, title);
            relaySt = `OHTTP 중계 · ${q.action}`;
            const ev = q.integrity && q.integrity.evidence;
            nodeSt = issue ? `${issue.ko} ${issue.codes.join(",")}` : `응답 · ${fmtMs(stageMs(q, "send"))}${ev && ev.result === "pass" ? ` · 증거 ${ev.steps_passed}/${ev.steps_total || 6}` : ""}`;
            if (q.action !== "PASS") setPath("core-blk", "done red", issue && issue.kind === "integrity" ? "응답 무결성 확인에서 차단" : "응답 반입 검사에서 차단");
          } else if (q.route === "int-ai") {
            setPath("core-int", `done ${q.decision === "RESTRICT_INT" ? "amber" : "green"}`, title);
            intSt = `${q.code || (q.codes || [])[0] || q.decision} · ${fmtMs(stageMs(q, "send"))}`;
          } else {
            setPath("core-blk", "done red", title);
            blkSt = `${(q.codes || []).join(",") || q.decision || "BLOCK"}`;
          }
        }
      }
      // 4) 노드 상태 글자(관측값)
      const sdpn = S.sdpn || {};
      const quarantined = new Set((sdpn.quarantined || []).map((x) => x.terminal));
      for (const vm of ["term1", "term2"]) {
        const term = Object.keys(S.termMap).find((k) => S.termMap[k] === vm);
        const tinfo = term ? S.terms[term] : null;
        const isQ = term && quarantined.has(term);
        let st = tinfo ? `TS ${n2(tinfo.trust)} · 요청 ${tinfo.requests ?? "-"}` : "SDPN 관측 전";
        let cls = "";
        if (send && send.vm === vm) { st = `질문 ${send.ask} 처리 중 · ${fmtMs(t - send.t0)}`; cls = "busy"; }
        else if (S.lastSend && S.lastSend.vm === vm && S.lastSend.result && S.lastReq && vmOfQ(S.lastReq) === vm) { const r = S.lastSend.result; st = `${r.action || "?"} · ${r.decision || "-"} · TS ${r.trust ?? "-"}`; }
        if (running(vm) === false) cls += " off";
        if (isQ) cls += " hi-red";
        setNode(vm, cls.trim(), st, isQ ? "격리" : running(vm) === false ? "꺼짐" : "");
      }
      const pcBusy = !!S.curCmd;
      setNode("pc", pcBusy ? "busy" : "", pcBusy ? `n2sf ${S.curCmd.args.join(" ")} · ${fmtMs(t - S.curCmd.t0)}` : S.link ? (S.link.up ? `추적 중 · control ${S.link.rtt_ms ?? "-"} ms` : "control 닿지 않음") : "", "");
      const ctlUrl = (S.session && S.session.env && S.session.env.control_url) || (S.link && S.link.url) || "";
      const sb = $("sb-ctl");
      if (sb && ctlUrl) sb.textContent = `관리망 ${ctlUrl.replace(/^http:\/\//, "")}`;
      setNode("ctl", S.link && S.link.up === false ? "hi-red" : "", S.link ? (S.link.up ? "관제 API 응답" : `${S.link.detail || "연결 안 됨"}`) : "", "");
      setNode("core", coreCls, coreSt || (sdpn.kpis ? `누적 요청 ${sdpn.kpis.total}` : ""), sdpn.enabled === false ? "SDPN 꺼짐" : "");
      const k = sdpn.kpis || {};
      setNode("int", intSt ? "hi-green" : "", intSt || (k.int != null ? `처리 ${k.int}` : ""), "");
      setNode("blk", blkSt ? "hi-red" : "", blkSt || (k.block != null ? `차단 ${k.block} · 격리 ${k.quarantine}` : ""), "");
      const attackOnRelay = S.attack && /^C0/.test(S.attack);
      setNode("relay", `${running("relay") === false ? "off" : ""} ${relaySt ? "hi-blue" : ""}`.trim(), relaySt || (k.ext != null ? `외부 처리 ${k.ext}` : ""), attackOnRelay ? `${S.attack} 훅` : running("relay") === false ? "꺼짐" : "");
      setNode("node", `${running("node") === false ? "off" : ""} ${nodeSt ? (/위협|무결성/.test(nodeSt) ? "hi-red" : "hi-blue") : ""}`.trim(), nodeSt || (sdpn.ext ? `ext ${sdpn.ext.policy_status || "-"}${sdpn.ext.held ? " · 보류" : ""}` : ""), S.attack && !attackOnRelay ? `${S.attack} 훅` : running("node") === false ? "꺼짐" : "");
      const gwOff = running("gw") === false;
      $("gwFrame").setAttribute("class", `tn-gw-frame${gwOff ? " off" : ""}`);

      // 5) 지금 줄
      let now = "";
      if (send) now = `<b>${esc(send.vm)}</b> 질문 ${esc(send.ask)} 보냄 ${fmtT(send.t0)} → ${q && q.t_score != null ? `gw 점수 계산 관측 ${fmtT(q.t_score)}${q.t_route != null ? ` → 배정 ${esc(q.decision)} 관측 ${fmtT(q.t_route)}` : ""}` : "gw 관측 대기"} · ${fmtMs(t - send.t0)} 경과`;
      else if (S.curCmd) now = `실행 중 <b>n2sf ${esc(S.curCmd.args.join(" "))}</b> · ${fmtMs(t - S.curCmd.t0)} 경과`;
      else if (S.lastReq) {
        const L = S.lastReq;
        now = `마지막 완료 REQ ${esc(L.id)} · ${esc(L.vm || vmOfTerm(S, L.terminal) || "단말 ?")} · ${esc(L.decision || "-")} → ${esc(L.route || "목적지 없음")} · ${esc(L.action || "")} ${esc((L.codes || []).join(","))} · gw 실측 ${fmtMs(L.latency_ms)}${L.send && L.send.t_answer ? ` · PC 관측 왕복 ${fmtMs(L.send.t_answer - L.send.t0)}` : ""}`;
      } else now = "관측된 요청 없음";
      R.now.innerHTML = now;
    }

    function stageMs(q, name) {
      const s = (q.stages || []).find((x) => x.stage === name);
      return s ? Number(s.latency_ms) : NaN;
    }

    function paintSide(S, t) {
      const sdpn = S.sdpn || {};
      const quarantined = new Set((sdpn.quarantined || []).map((x) => x.terminal));
      const terms = Object.values(S.terms).sort((a, b) => String(vmOfTerm(S, a.terminal) || a.terminal).localeCompare(String(vmOfTerm(S, b.terminal) || b.terminal)));
      R.terms.innerHTML = terms.length ? terms.map((x) => {
        const v = isNum(x.trust) ? x.trust : 0;
        const tone = v < 0.4 ? "red" : v < 0.7 ? "amber" : "green";
        const vm = vmOfTerm(S, x.terminal);
        return `<div class="trk-term"><span class="trk-term-n">${esc(vm || "단말")}<small>${esc(short(x.terminal, 8))}</small></span>
          <span class="trk-bar"><i class="${tone}" style="width:${Math.round(v * 100)}%"></i><em style="left:70%"></em><em style="left:40%"></em></span>
          <span class="trk-term-v ${tone}">${n2(x.trust)}</span>${quarantined.has(x.terminal) ? '<span class="trk-tag red">격리</span>' : ""}</div>`;
      }).join("") : '<div class="trk-mute">요청이 들어오면 단말이 표시됩니다.</div>';
      R.trust.innerHTML = trustChart(S, t);
      const k = sdpn.kpis;
      R.kpis.innerHTML = k ? [["요청", k.total], ["외부", k.ext], ["내부", k.int], ["Restrict", k.restrict], ["차단", k.block], ["격리", k.quarantine], ["위협", k.threat]].map(([a, b]) => `<span><small>${a}</small><b>${b ?? "-"}</b></span>`).join("") : '<div class="trk-mute">관측 전</div>';
      const g = sdpn.n2sf_guard || {};
      const qs = sdpn.quarantined || [];
      R.gov.innerHTML = sdpn.kpis ? `
        <div>SDPN ${sdpn.enabled === false ? '<b class="red">꺼짐</b>' : "켜짐"} · 외부 목적지 ${esc((sdpn.ext && sdpn.ext.policy_status) || "-")}${sdpn.ext_hold ? ' · <b class="red">SDPN 외부 보류</b>' : ""}${sdpn.ext_resume_request ? " · 재개 요청 있음" : ""}</div>
        <div>격리 ${qs.length ? qs.map((x) => `<b class="red">${esc(vmOfTerm(S, x.terminal) || short(x.terminal, 8))}</b>${x.resume_requested ? "(해제 요청됨)" : ""}`).join(", ") : "없음"}</div>
        <div>n2sf_guard ${esc(g.enforcer || "-")} · 적용된 정책 ${esc(g.applied_profile || "-")} / 요청한 정책 ${esc(g.wanted_profile || "-")} ${g.synced ? "· 일치" : g.synced === false ? '· <b class="amber">불일치</b>' : ""}</div>
        ${S.attack ? `<div>공격 훅 <b class="red">${esc(S.attack)}</b> 켜짐</div>` : ""}` : "";
      paintIntegrity(S);
      const lastState = S.log.slice().reverse().find((x) => x.src === "gw-core");
      R.stateAge.textContent = lastState ? `마지막 gw 관측 ${fmtT(lastState.t)}` : "";
      const st = S.curStep || S.steps[S.steps.length - 1];
      if (st) {
        const res = S.lastSend && S.lastSend.step === st.id && S.lastSend.result ? S.lastSend.result : null;
        R.step.innerHTML = `<div class="trk-step-h"><b>${esc(st.id)}</b> ${esc(st.title || "")} <span class="trk-tag ${st.state === "ok" ? "green" : st.state === "run" ? "blue" : "red"}">${st.state === "run" ? `진행 ${fmtMs(t - st.t0)}` : st.state === "ok" ? "정상" : st.state === "cancel" ? "취소" : "실패"}</span></div>
          <div class="trk-step-e">기대: ${esc(st.expect || "-")}</div>
          ${res ? `<div class="trk-step-r">실제 단말 결과: ${esc(res.action || "?")} ${esc((res.codes || []).join(","))} · ${esc(res.decision || "-")} · ${esc(res.dest || "목적지 없음")} · TS ${esc(res.trust ?? "-")}</div>` : ""}`;
        R.stepAge.textContent = st.t1 != null ? `${fmtT(st.t0)}–${fmtT(st.t1)}` : `${fmtT(st.t0)} 시작`;
      } else { R.step.innerHTML = '<div class="trk-mute">실행한 단계 없음</div>'; R.stepAge.textContent = ""; }
    }

    /** 실시간 층 셈(요청마다) + DeepProve 사후 표본 감사 집계(요청 참조값 없음, 표본별 열람은 감사자 화면) */
    function paintIntegrity(S) {
      const sd = S.sdpn || {};
      const ig = sd.integrity || {};
      const c = ig.counts;
      const dp = ig.dp || {};
      const sum = sd.dp_audit || {};
      if (!c && !sum.available && !S.audit.length) {
        R.integ.innerHTML = '<div class="trk-mute">관측 전</div>';
        R.integAge.textContent = "";
        return;
      }
      const failed = c ? (c.transport_fail || 0) + (c.precheck_fail || 0) + (c.evidence_fail || 0) : 0;
      const L = S.lastReq && S.lastReq.integrity;
      const lastLine = L ? (() => {
        const ev = L.evidence || {};
        const parts = ["certificate", "transport", "precheck"].map((k) => `${LAYER_KO[k]} ${RESULT_KO[(L[k] || {}).result] || "-"}`);
        parts.push(`처리 증거 ${ev.steps_passed ?? 0}/${ev.steps_total || 6}${ev.code ? ` ${ev.code}` : ""}`);
        return `<div>마지막 요청 · ${esc(parts.join(" · "))}${L.simulated ? " · 모의" : ""}</div>`;
      })() : "";
      const state = sum.available === false ? "감사 키 없음" : sum.available ? (!sum.enabled ? "꺼짐" : sum.force ? "강제 표본" : `비율 ${n2((sum.rate || 0) * 100, 1)}%`) : "-";
      const reg = sum.registry || [];
      const ex = Object.entries(dp.excluded_by || {}).map(([k, n]) => `${DP_REASON_KO[k] || k} ${n}`).join(", ");
      const res = Object.entries(dp.results || {});
      const resHtml = res.length ? res.map(([k, n]) => `<b class="${k === "A-OK" ? "green" : "red"}">${esc(k)} ${n}</b>`).join(" · ") : "없음";
      R.integ.innerHTML = `
        ${c ? `<div>실시간 확인 ${c.checked || 0}건 · 증거 통과 ${c.evidence_ok || 0} · ${failed ? `<b class="red">실패 ${failed}</b>` : "실패 0"}${c.transport_fail ? ` (전송 ${c.transport_fail})` : ""}${c.precheck_fail ? ` (사전 확인 ${c.precheck_fail})` : ""}</div>` : ""}
        ${lastLine}
        <div>DeepProve 사후 표본 · ${esc(state)}${sum.simulated ? " · 모의" : ""} · 신뢰 모드 L</div>
        <div>등록 모델 ${sum.available ? `${sum.registry_active ?? 0}/${reg.length}${reg.length ? ` (${esc(reg.map((x) => x.dp_reg_id + (x.active ? "" : " 대기")).join(", "))})` : ""}` : "-"}${sum.available && !sum.registry_active ? ' · <b class="amber">표본 대상 모델 없음</b>' : ""}</div>
        <div>표본 ${dp.sampled || 0}건 · 내보낸 표본 ${dp.exported || 0}건 · 제외 ${dp.excluded || 0}건${ex ? ` (${esc(ex)})` : ""}</div>
        <div>증명 결과 ${resHtml}${dp.rejected ? ` · <b class="red">거부 ${dp.rejected}</b>` : ""}</div>
        <div>학습 사용 여부 · 범위 밖</div>`;
      const lastA = S.audit[S.audit.length - 1];
      R.integAge.textContent = lastA ? `마지막 감사 관측 ${fmtT(lastA.t)}` : "";
    }

    function trustChart(S, t) {
      const keys = Object.keys(S.trust);
      if (!keys.length) return "";
      const T = Math.max(endT(), 1);
      const W = 300, H = 96, pad = 4;
      const x = (v) => pad + (Math.min(v, t) / T) * (W - pad * 2);
      const y = (v) => pad + (1 - v) * (H - pad * 2);
      const colors = ["#2563eb", "#9333ea", "#0891b2", "#be123c"];
      const lines = keys.map((k, i) => {
        const pts = S.trust[k].filter((p) => p.t <= t);
        if (!pts.length) return "";
        let d = `M ${x(pts[0].t).toFixed(1)} ${y(pts[0].v).toFixed(1)}`;
        for (let j = 1; j < pts.length; j++) d += ` H ${x(pts[j].t).toFixed(1)} V ${y(pts[j].v).toFixed(1)}`;
        d += ` H ${x(t).toFixed(1)}`;
        const c = colors[i % colors.length];
        const dots = pts.map((p) => `<circle cx="${x(p.t).toFixed(1)}" cy="${y(p.v).toFixed(1)}" r="2.2" fill="${c}"><title>${esc(vmOfTerm(S, k) || short(k))} ${fmtT(p.t)} TS ${n2(p.v)} (${esc(p.why)})</title></circle>`).join("");
        return `<path d="${d}" fill="none" stroke="${c}" stroke-width="1.4"/>${dots}<text x="${W - 2}" y="${y(pts[pts.length - 1].v) - 3}" text-anchor="end" class="trk-chart-l" fill="${c}">${esc(vmOfTerm(S, k) || short(k, 6))}</text>`;
      }).join("");
      return `<svg viewBox="0 0 ${W} ${H}" class="trk-chart" preserveAspectRatio="none">
        <line x1="0" x2="${W}" y1="${y(0.7)}" y2="${y(0.7)}" class="th1"/><line x1="0" x2="${W}" y1="${y(0.4)}" y2="${y(0.4)}" class="th2"/>
        <line x1="${x(t)}" x2="${x(t)}" y1="0" y2="${H}" class="now"/>${lines}</svg>`;
    }

    function paintWaterfall(S) {
      const rows = S.reqs.filter((q) => q.t_score != null || q.t_done != null);
      if (!rows.length) { R.wf.innerHTML = '<div class="trk-mute">관측된 요청 없음</div>'; return; }
      R.wf.innerHTML = rows.map((q) => {
        const tone = toneOfReq(q);
        const vm = q.vm || vmOfTerm(S, q.terminal) || "단말 ?";
        const stages = (q.stages || []).filter((s) => s.result !== "not_reached");
        const total = stages.reduce((a, s) => a + (Number(s.latency_ms) || 0), 0) || 1;
        const bars = q.t_done == null
          ? `<span class="trk-wf-wait">gw 처리 중 · 점수 계산 관측 ${fmtT(q.t_score)}${q.decision ? ` · 배정 ${esc(q.decision)}` : ""}</span>`
          : stages.map((s) => `<i class="st-${esc(s.result)}" style="width:${Math.max(0.6, (Number(s.latency_ms) / total) * 100).toFixed(2)}%" title="${esc(STAGE_KO[s.stage] || s.stage)} ${esc(s.result)} ${fmtMs(Number(s.latency_ms))}${(s.codes || []).length ? ` · ${esc(s.codes.join(","))}` : ""}"></i>`).join("");
        const top = stages.slice().sort((a, b) => b.latency_ms - a.latency_ms).slice(0, 2).map((s) => `${STAGE_KO[s.stage] || s.stage} ${fmtMs(Number(s.latency_ms))}`).join(" · ");
        const open = P.openReq === q.id;
        const pcRt = q.send && q.send.t_answer ? fmtMs(q.send.t_answer - q.send.t0) : "";
        return `<div class="trk-wf-row ${tone}${open ? " open" : ""}" data-req="${esc(q.id)}" data-t="${q.t_done ?? q.t_score ?? q.t0}">
          <div class="trk-wf-h"><b>${esc(q.step || "")}</b> <span>${esc(vm)}</span> <span>${esc(q.grade || "?")}</span> <code>${esc(q.id)}</code>
            <span class="trk-tag ${tone}">${esc(q.decision || "…")}</span> <span>${esc(q.action || "")} ${esc((q.codes || []).join(","))}</span>${integTag(q)}
            <span class="trk-grow"></span><span>TS ${n2(q.trust_before)}→${n2(q.trust_after)}</span> <b>${q.t_done != null ? fmtMs(q.latency_ms) : "…"}</b></div>
          <div class="trk-wf-bar">${bars}</div>
          <div class="trk-wf-f">${q.t_done != null ? `gw 실측 ${esc(top)}${pcRt ? ` · PC 관측 왕복 ${pcRt}` : ""} · 완료 관측 ${fmtT(q.t_done)}` : ""}</div>
          ${open ? detail(q) : ""}
        </div>`;
      }).join("");
      if (P.follow || P.mode === "replay") R.wf.scrollTop = R.wf.scrollHeight;
    }

    function integTag(q) {
      const iv = q.integrity;
      if (!iv) return "";
      const ev = iv.evidence || {};
      const bad = ["transport", "precheck"].find((k) => (iv[k] || {}).result === "block");
      if (bad) return ` <span class="trk-tag red">${esc(LAYER_KO[bad])} 실패</span>`;
      if (ev.result === "block") return ` <span class="trk-tag red">증거 ${ev.steps_passed}/${ev.steps_total || 6}</span>`;
      if (ev.result === "pass") return ` <span class="trk-tag green">증거 ${ev.steps_passed}/${ev.steps_total || 6}</span>`;
      return "";
    }

    function integrityTable(iv) {
      if (!iv) return "";
      const ev = iv.evidence || {};
      const cell = (r) => `<td class="st-${esc(r || "not_reached")}">${esc(RESULT_KO[r] || r || "-")}</td>`;
      const rows = [
        ["certificate", (iv.certificate || {}).result, (iv.certificate || {}).ref || "-"],
        ["transport", (iv.transport || {}).result, `${iv.channel === "ohttp" ? "OHTTP" : "내부"}${((iv.transport || {}).codes || []).length ? " " + iv.transport.codes.join(",") : ""}`],
        ["precheck", (iv.precheck || {}).result, ((iv.precheck || {}).codes || []).join(",") || "-"],
        ["evidence", ev.result, `${ev.steps_passed ?? 0}/${ev.steps_total || 6}${ev.code ? ` ${ev.code} · ${stepKo(ev.failed_step)}` : ""}${ev.model_id ? ` · ${ev.model_id}` : ""}`],
      ].map(([k, r, c]) => `<tr><td>${esc(LAYER_KO[k])}</td>${cell(r)}<td colspan="2">${esc(c)}</td></tr>`).join("");
      return `<table><tr><th>응답 무결성${iv.simulated ? " (모의)" : ""}</th><th>결과</th><th colspan="2">코드 · 단계</th></tr>${rows}</table>`;
    }

    function detail(q) {
      const st = (q.stages || []).map((s) => `<tr><td>${esc(STAGE_KO[s.stage] || s.stage)}</td><td class="st-${esc(s.result)}">${esc(s.result)}</td><td>${fmtMs(Number(s.latency_ms))}</td><td>${esc((s.codes || []).join(","))}</td></tr>`).join("");
      const row = q.row || {};
      const cand = (row.candidates || []).map((c) => `${esc(c.id)} ${c.selected ? "선택" : c.eligible ? "가능" : `제외(${esc((c.exclusions || []).join(", "))})`}`).join(" · ");
      return `<div class="trk-wf-d">
        <div>사유 ${esc(q.reason_ko || row.reason_ko || "-")} · 규칙 ${esc(q.rule_row || row.rule_row || "-")} · 경로 ${esc(row.path_mode || "-")}</div>
        ${cand ? `<div>후보 ${cand}</div>` : ""}
        ${(q.contributors || []).length ? `<div>신뢰도 하락 요인 ${q.contributors.map((c) => `${esc(c.label || c.feature || c.name)} ${n2(c.delta)}`).join(", ")}</div>` : ""}
        ${q.termResult && q.termResult.answer ? `<div>단말 응답: ${esc(q.termResult.answer)}</div>` : ""}
        <table><tr><th>단계</th><th>결과</th><th>실측</th><th>코드</th></tr>${st}</table>
        ${integrityTable(q.integrity)}
        <div class="trk-mute">gw 시각 ${q.gts_score ?? "-"} → ${q.gts_done ?? "-"} · 관측(PC) ${fmtT(q.t_score)} → ${fmtT(q.t_done)}</div>
      </div>`;
    }

    function paintLog(S) {
      const rows = S.log.slice(-400);
      R.log.innerHTML = rows.map((x) => `<div class="trk-log-r ${esc(x.tone)}" data-t="${x.t}"><time>${fmtT(x.t)}</time><span class="trk-src s-${esc(x.src)}">${esc(SRC_KO[x.src] || x.src)}</span><span>${esc(x.text)}</span></div>`).join("");
      R.log.scrollTop = R.log.scrollHeight;
      const lines = S.tool.slice(-600);
      R.tool.innerHTML = lines.map((x) => `<span class="${x.cls}" data-t="${x.t}"><time>${fmtT(x.t)}</time> ${esc(x.line)}</span>`).join("\n");
      R.tool.scrollTop = R.tool.scrollHeight;
    }

    function paintHead(S) {
      const live = P.mode === "live";
      const ses = S.session || (P.recs[0] && P.recs[0].kind === "session.start" ? Object.assign({}, P.recs[0].data) : null);
      R.mode.className = `trk-mode ${live ? (P.ended ? "ended" : "live") : P.mode === "replay" ? "replay" : ""}`;
      R.mode.textContent = live ? (P.ended ? "기록 종료" : "실시간 기록 중") : P.mode === "replay" ? "기록 재생 중" : "대기";
      R.file.textContent = ses ? `${ses.label || ""} · ${ses.file || P.name || ""}` : P.name || "";
      R.link.innerHTML = S.link ? `<i class="${S.link.up ? "green" : "red"}"></i>control ${esc((S.session && S.session.env && S.session.env.control_url) || S.link.url || "")} ${S.link.up ? "" : `· ${esc(S.link.detail || "")}`}` : "";
      R.vms.innerHTML = Object.keys(S.vms).length ? VMS.map((v) => { const x = S.vms[v]; const c = !x ? "" : x.running === true ? "green" : x.running === false ? "red" : ""; return `<span class="trk-vm ${c}" title="VirtualBox ${esc(x && x.vbox)} 관측 ${x ? fmtT(x.t) : "-"}">${v}</span>`; }).join("") : (S.vboxError ? `<span class="trk-vm">VirtualBox ${esc(S.vboxError)}</span>` : "");
      if (A.live) A.live.hidden = !(P.mode === "replay" && P.live);
      if (A.follow) A.follow.hidden = !(live && !P.ended && !P.follow);
      R.empty.hidden = P.recs.length > 0;
    }

    function paintTimeline(S) {
      const T = Math.max(endT(), 1);
      const pct = (v) => `${((v / T) * 100).toFixed(3)}%`;
      const steps = S.steps.map((st) => `<div class="trk-lane-step ${st.state}" style="left:${pct(st.t0)};width:${pct(Math.max((st.t1 ?? P.t) - st.t0, T / 400))}" title="${esc(st.id)} ${esc(st.title || "")}"><span>${esc(st.id)}</span></div>`).join("");
      const reqs = S.reqs.filter((q) => q.t_done != null).map((q) => `<i class="trk-lane-req ${toneOfReq(q)}" style="left:${pct(q.t_done)}" title="REQ ${esc(q.id)} ${esc(q.decision || "")} ${esc(q.action || "")}"></i>`).join("");
      const downs = [];
      let downAt = null;
      for (const x of S.log) {
        if (x.kind !== "link") continue;
        if (/안 됨/.test(x.text) && downAt == null) downAt = x.t;
        else if (!/안 됨/.test(x.text) && downAt != null) { downs.push([downAt, x.t]); downAt = null; }
      }
      if (downAt != null) downs.push([downAt, P.t]);
      const down = downs.map(([a, b]) => `<div class="trk-lane-down" style="left:${pct(a)};width:${pct(Math.max(b - a, T / 500))}" title="control 연결 안 됨"></div>`).join("");
      // 전체 기록 기준 표시(재생 위치 뒤의 단계도 미리 보이도록, 위치 표시만)
      const future = P.mode === "replay" ? futureMarks(T) : "";
      R.lanes.innerHTML = `<div class="trk-lane">${future}${steps}</div><div class="trk-lane thin">${down}${reqs}</div>`;
      R.head.style.left = pct(P.t);
    }

    function futureMarks(T) {
      // 재생 중 아직 적용하지 않은 단계 구간(회색, 위치만). 내용은 재생 위치가 닿을 때 보인다
      const out = [];
      const open = {};
      for (let i = P.idx; i < P.recs.length; i++) {
        const r = P.recs[i];
        if (r.kind === "step.start") open[r.data.step] = r.t;
        else if (r.kind === "step.end" && open[r.data.step] != null) { out.push([open[r.data.step], r.t, r.data.step]); delete open[r.data.step]; }
      }
      return out.map(([a, b, id]) => `<div class="trk-lane-step future" style="left:${((a / T) * 100).toFixed(3)}%;width:${(((b - a) / T) * 100).toFixed(3)}%"><span>${esc(id)}</span></div>`).join("");
    }

    function paintClock() {
      const T = endT();
      R.clock.textContent = `${fmtT(P.t)} / ${fmtT(T)}`;
      const w0 = P.S.session ? P.S.session.wall0 : P.wall0;
      R.wall.textContent = w0 != null ? `실제 시각 ${fmtWall(w0 + P.t)}` : "";
      A.play.textContent = P.playing ? "❚❚" : "▶";
    }

    // 무거운 판(목록·표)은 기록이 적용됐을 때만, 시계·경과 시간·재생 위치는 짧은 주기로 다시 그린다
    let lanesAt = 0;
    function paint(force) {
      const S = P.S;
      const changed = force || P.painted !== S.version;
      if (changed) {
        P.painted = S.version;
        paintHead(S);
        paintWaterfall(S);
        paintLog(S);
      }
      paintSide(S, P.t);
      paintTopo(S, P.t);
      const now = performance.now();
      if (changed || now - lanesAt > 1000) { lanesAt = now; paintTimeline(S); }
      else R.head.style.left = `${((P.t / Math.max(endT(), 1)) * 100).toFixed(3)}%`;
      paintClock();
    }

    // -------------------------------------------------------------- 시계
    let lastFrame = performance.now();
    let lastPaint = 0;
    function frame(now) {
      const dt = now - lastFrame;
      lastFrame = now;
      const before = P.idx;
      if (P.mode === "live" && P.follow && !P.ended) {
        P.t = Math.max(liveNow(), lastT());
        applyUpTo(P.t);
      } else if (P.playing) {
        let t = P.t + dt * P.speed;
        const next = P.recs[P.idx];
        if (P.gaps && next && next.t - t > GAP_MS) t = next.t - 300;
        const end = endT();
        if (t >= end) {
          t = end;
          if (P.mode === "live" && !P.ended) { P.follow = true; P.playing = false; }
          else P.playing = false;
        }
        P.t = t;
        applyUpTo(t);
      }
      const interval = P.playing && P.speed > 1 ? 50 : 100;
      if (P.idx !== before || now - lastPaint > interval) { lastPaint = now; paint(false); }
      requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);

    // -------------------------------------------------------------- 조작
    function scrubAt(ev) {
      const rect = R.track.getBoundingClientRect();
      const x = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
      if (P.mode === "live") P.follow = false;
      seek(x * endT());
    }
    let dragging = false;
    R.track.addEventListener("pointerdown", (ev) => { dragging = true; R.track.setPointerCapture(ev.pointerId); scrubAt(ev); });
    R.track.addEventListener("pointermove", (ev) => { if (dragging) scrubAt(ev); });
    R.track.addEventListener("pointerup", () => { dragging = false; });
    A.play.addEventListener("click", () => {
      if (P.mode === "empty") return;
      if (P.mode === "live" && P.follow && !P.ended) { P.follow = false; P.playing = false; paint(true); return; }
      if (!P.playing && P.t >= endT() - 1 && (P.mode === "replay" || P.ended)) seek(0);
      P.playing = !P.playing;
      lastFrame = performance.now();
      paint(true);
    });
    A.home.addEventListener("click", () => { if (P.mode === "live") P.follow = false; P.playing = false; seek(0); });
    A.speed.addEventListener("change", () => { P.speed = Number(A.speed.value) || 1; });
    A.gaps.addEventListener("change", () => { P.gaps = A.gaps.checked; });
    if (A.follow) A.follow.addEventListener("click", () => { P.follow = true; P.playing = false; paint(true); });
    if (A.live) A.live.addEventListener("click", () => backToLive());
    function seekFromRow(ev) {
      const row = ev.target.closest("[data-t]");
      if (!row) return;
      if (P.mode === "live") P.follow = false;
      P.playing = false;
      seek(Number(row.dataset.t) + 0.01);
    }
    R.log.addEventListener("click", seekFromRow);
    R.tool.addEventListener("click", seekFromRow);
    R.wf.addEventListener("click", (ev) => {
      const row = ev.target.closest("[data-req]");
      if (!row) return;
      P.openReq = P.openReq === row.dataset.req ? null : row.dataset.req;
      paint(true);
    });

    // -------------------------------------------------------------- 바깥에서 쓰는 API
    function beginLive() {
      P.live = { recs: [], wall0: null, ended: false };
      useLive();
    }
    function useLive() {
      if (!P.live) return;
      P.mode = "live";
      P.recs = P.live.recs;
      P.wall0 = P.live.wall0;
      P.ended = P.live.ended;
      P.name = "";
      P.S = newState(); P.idx = 0; P.t = 0;
      P.follow = !P.ended; P.playing = false;
      applyUpTo(P.ended ? lastT() : Math.max(liveNow(), lastT()));
      P.t = P.ended ? lastT() : Math.max(liveNow(), lastT());
      paint(true);
      if (opts.onMode) opts.onMode("live");
    }
    function pushLive(rec) {
      if (!P.live) beginLive();
      if (rec.kind === "session.start") { P.live.wall0 = rec.wall - rec.t; if (P.mode === "live") P.wall0 = P.live.wall0; }
      if (rec.kind === "session.end") { P.live.ended = true; if (P.mode === "live") P.ended = true; }
      P.live.recs.push(rec);
      if (P.mode === "live" && P.follow) { applyUpTo(Math.max(liveNow(), rec.t)); P.t = Math.max(P.t, rec.t); }
      schedulePaint();
    }
    // 창이 가려져 requestAnimationFrame 이 멈춰도 새 기록은 곧바로 화면에 반영한다
    let paintTimer = null;
    function schedulePaint() {
      if (paintTimer) return;
      paintTimer = setTimeout(() => { paintTimer = null; paint(false); }, 80);
    }
    function loadRecording(recs, name) {
      const list = (recs || []).slice().sort((a, b) => (a.t - b.t) || (a.i - b.i));
      P.mode = "replay";
      P.recs = list;
      P.name = name || "";
      P.ended = true;
      P.wall0 = list.length ? list[0].wall - list[0].t : null;
      P.S = newState(); P.idx = 0; P.t = 0; P.playing = false; P.openReq = null;
      applyUpTo(0);
      paint(true);
      if (opts.onMode) opts.onMode("replay");
    }
    function backToLive() { if (P.live) useLive(); }

    paint(true);
    return { beginLive, pushLive, loadRecording, backToLive, hasLive: () => !!P.live, mode: () => P.mode, state: () => P.S, seek: (t) => seek(t) };
  }

  global.N2SFTracker = { create, _test: { newState, apply, cmdTargets, fmtT, fmtMs, responseIssue } };
})(typeof window !== "undefined" ? window : globalThis);
