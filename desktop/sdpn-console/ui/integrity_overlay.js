// 응답 무결성 분석 창(분할 시연 위에 뜨는 플로팅 창).
//
// 분할 시연 좌측의 업무 단말(테스트 모드 /termui/)이 질의를 마치면 요청 ID 만 알린다.
//   단말 → 앱  {type:"n2sf-termui:analysis", req}   (앱이 hello 에 features:["analysis"] 를 주었을 때만, doc_viewer.js 가 답한다)
// 앱은 그 단말 출처(테스트 모드 서버)의 GET /test/analysis?req= 를 읽어 그린다:
//   오간 경로(바이트·시간) · 질의와 모델 응답 · 요청별 검증식(SHA-256 · Ed25519 · AES-128-GCM) · 응답 내용의 차이(diff) · DeepProve 대조(모의).
// VM 모드는 vm_analysis.js가 같은 요청의 단말 표시값과 실제 관제 판정을 결합한다.
// 분석 데이터는 신뢰하지 않는다: 모든 글은 textContent 로만 넣고 길이를 자른다.
(() => {
  "use strict";
  const FRAME_ORIGIN = /^http:\/\/(127\.0\.0\.1|localhost):\d{1,5}$/;
  const LIM = 20000;
  const STEP_KO = { present: "증거 존재·형식", key: "승인 키 서명", model: "승인 모델", binding: "확인서와 본문 일치", fresh: "중복·만료 확인", hash: "응답 해시" };
  const OUTCOME_KO = { sampled: "표본 선정", forced: "표본 강제(시연)", excluded: "대상 아님", capped: "일 상한", none: "대상 아님" };
  const REASON_KO = { not_registered: "미등록 모델", no_response: "받은 응답 없음", no_gen_meta: "생성 메타데이터 없음" };
  const BACKEND_KO = { ollama: "Ollama", mock: "모의 응답" };
  const FAIL_KO = { transport: "응답 캡슐 변조", evidence: "서명과 다른 응답", threat: "응답 내용 위협" };

  (window.N2SF_HOST_FEATURES = window.N2SF_HOST_FEATURES || []).push("analysis");

  let panel = null;
  let last = null; // { origin, req, data }
  let pollTimer = 0;

  const str = (v, n) => (typeof v === "string" ? v : v == null ? "" : String(v)).slice(0, n || LIM);
  const $ = (id) => document.getElementById(id);
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function hx(h, head = 16, tail = 8) {
    const s = str(h, 200);
    return s.length > head + tail + 1 ? s.slice(0, head) + "…" + s.slice(-tail) : s || "-";
  }
  function num(n) {
    const x = Number(n);
    return Number.isFinite(x) ? x.toLocaleString("ko-KR") : "-";
  }
  function splitPane() {
    const v = $("viewSplit");
    return v && !v.classList.contains("hidden") ? v.querySelector(".split-right") : null;
  }

  // ---- 단어 단위 diff(공통 앞·뒤를 걷어낸 뒤 가운데만 LCS) ----
  function tokens(s) {
    return s.match(/\s+|[^\s]+/g) || [];
  }
  function diff(a, b) {
    const A = tokens(a);
    const B = tokens(b);
    let p = 0;
    while (p < A.length && p < B.length && A[p] === B[p]) p++;
    let q = 0;
    while (q < A.length - p && q < B.length - p && A[A.length - 1 - q] === B[B.length - 1 - q]) q++;
    const a1 = A.slice(p, A.length - q);
    const b1 = B.slice(p, B.length - q);
    const mid = [];
    if (a1.length * b1.length > 250000) {
      a1.forEach((t) => mid.push(["del", t]));
      b1.forEach((t) => mid.push(["ins", t]));
    } else {
      const n = a1.length;
      const m = b1.length;
      const L = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
      for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = a1[i] === b1[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
      let i = 0;
      let j = 0;
      while (i < n || j < m) {
        if (i < n && j < m && a1[i] === b1[j]) { mid.push(["eq", a1[i]]); i++; j++; }
        else if (j < m && (i === n || L[i][j + 1] >= L[i + 1][j])) { mid.push(["ins", b1[j]]); j++; }
        else { mid.push(["del", a1[i]]); i++; }
      }
    }
    const ops = [];
    const push = (t, s) => {
      const top = ops[ops.length - 1];
      if (top && top[0] === t) top[1] += s;
      else ops.push([t, s]);
    };
    A.slice(0, p).forEach((t) => push("eq", t));
    mid.forEach(([t, s]) => push(t, s));
    A.slice(A.length - q).forEach((t) => push("eq", t));
    return ops;
  }

  // ---- 그리기 ----
  function section(title, tag) {
    const s = el("section", "ia-sec");
    const h = el("h3", "ia-h", title);
    if (tag) h.append(el("span", "ia-tag", tag));
    s.append(h);
    return s;
  }
  function mark(ok) {
    return ok === true ? ["ok", "✔"] : ok === false ? ["bad", "✘"] : ["skip", "–"];
  }
  function eqRow(tbl, sym, expr, value, ok, note) {
    const tr = el("tr");
    const [cls, m] = mark(ok);
    tr.append(el("td", "ia-sym", sym), el("td", "ia-expr", expr), el("td", "ia-val", value));
    const r = el("td", "ia-res " + cls, m);
    if (note) r.append(el("span", "ia-note", note));
    tr.append(r);
    tbl.append(tr);
  }

  function renderHops(d) {
    const s = section("오간 경로");
    const row = el("div", "ia-hops");
    (Array.isArray(d.hops) ? d.hops : []).slice(0, 8).forEach((h, i) => {
      if (i) row.append(el("div", "ia-arrow " + str(h.state, 10), "→"));
      const box = el("div", "ia-hop " + str(h.state, 10));
      box.style.animationDelay = i * 0.16 + "s";
      box.append(el("b", "", str(h.label, 40)));
      if (h.sub) box.append(el("span", "ia-hop-sub", str(h.sub, 60)));
      const meta = [];
      if (h.bytes != null) meta.push(num(h.bytes) + " B");
      if (h.ms != null && h.ms > 0) meta.push((h.ms / 1000).toFixed(1) + " s");
      if (meta.length) box.append(el("span", "ia-hop-meta", meta.join(" · ")));
      row.append(box);
    });
    s.append(row);
    return s;
  }

  function renderTexts(d) {
    const s = el("section", "ia-sec ia-two");
    const q = el("div", "ia-col");
    const p = d.prompt || {};
    const qh = el("h3", "ia-h", "질의");
    qh.append(el("span", "ia-tag", num(p.chars) + "자" + (p.attachments && p.attachments.length ? " · 첨부 " + p.attachments.length + "건" : "")));
    q.append(qh, el("pre", "ia-text", str(p.text, 4000)));
    (Array.isArray(p.attachments) ? p.attachments : []).slice(0, 10).forEach((a) => {
      q.append(el("div", "ia-att", d.vm ? "등록 자료 · " + str(a.name, 120) :
        str(a.grade, 2) + " · " + str(a.name, 120) + " · " + num(a.chars) + "자"));
    });
    const a = el("div", "ia-col");
    const m = d.model;
    const ah = el("h3", "ia-h", d.delivered ? "모델 응답" : "응답");
    if (m) {
      const meta = [str(m.name, 80), BACKEND_KO[m.backend] || str(m.backend, 20)];
      if (m.ms) meta.push((m.ms / 1000).toFixed(1) + " s");
      if (m.tokens_out) meta.push("토큰 " + num(m.tokens_in) + " → " + num(m.tokens_out));
      ah.append(el("span", "ia-tag", meta.join(" · ")));
    }
    a.append(ah);
    if (d.vm && d.received == null) {
      a.append(el("div", "ia-empty", d.stopped_at ? "응답 전달 중단 · " + str(d.stopped_at, 60) : "단말에 전달된 응답 없음"));
    } else if (!m && !d.vm) {
      a.append(el("div", "ia-empty", "AI 전송 전 차단 · " + str(d.stopped_at || "-", 20) + " 단계 차단"));
    } else if (d.received == null) {
      a.append(el("div", "ia-empty bad", "응답을 복호화하지 못해 전달하지 않았습니다."));
    } else {
      const pre = el("pre", "ia-text" + (d.delivered ? "" : " cut"));
      const t = str(d.received, 8000);
      const th = d.threat && d.threat.text ? str(d.threat.text, 400) : "";
      const at = th ? t.indexOf(th) : -1;
      if (at >= 0) {
        pre.append(document.createTextNode(t.slice(0, at)), el("mark", "ia-threat", th), document.createTextNode(t.slice(at + th.length)));
      } else {
        pre.textContent = t;
      }
      a.append(pre);
      if (!d.delivered) a.append(el("div", "ia-cut", "전달 안 함 · " + (FAIL_KO[d.fail] || (d.codes || []).join(", "))));
    }
    s.append(q, a);
    return s;
  }

  function renderVerify(d) {
    if (d.vm) return renderVmVerify(d);
    const ev = d.evidence;
    if (!ev) return null;
    const s = section("요청별 검증", d.route === "ext-ai" ? "OHTTP · 처리 증거" : "내부 mTLS · 처리 증거");
    const tbl = el("table", "ia-eq");
    eqRow(tbl, "h_req", "모델 입력과 서명된 입력 해시 대조", hx(ev.h_req), ev.message && ev.message.req_sha256 === ev.h_req);
    const cap = d.capsule;
    if (cap) {
      eqRow(tbl, "c", "응답 암호화 (AES-128-GCM)", num(cap.len) + " B · tag " + hx(cap.tag, 12, 4), true);
      eqRow(tbl, "Open", "응답 복호화", cap.open_recv ? "통과" : "태그 검증 실패", cap.open_recv);
    }
    eqRow(tbl, "h_node", "서명된 출력의 해시", hx(ev.h_signed), true);
    eqRow(tbl, "σ", "노드 서명 · " + str(ev.node_kid, 30), hx(ev.sig, 16, 8), true);
    eqRow(tbl, "Verify", "처리 노드 서명 검증 (Ed25519)", ev.sig_ok == null ? "확인 안 함" : ev.sig_ok ? "통과" : "실패", ev.sig_ok);
    eqRow(tbl, "h_recv", "수신한 응답의 해시", ev.h_received ? hx(ev.h_received) : "-", ev.h_received ? true : null);
    eqRow(tbl, "6단계", "서명된 출력과 받은 응답의 해시 대조", ev.hash_match == null ? "-" : ev.hash_match ? "일치" : "불일치", ev.hash_match);
    s.append(tbl);
    const steps = el("div", "ia-steps");
    (Array.isArray(ev.steps) ? ev.steps : []).slice(0, 6).forEach((st, i) => {
      steps.append(el("span", "ia-step " + str(st.result, 12), i + 1 + " " + (STEP_KO[st.key] || str(st.key, 20))));
    });
    s.append(steps);
    const mm = el("div", "ia-msg");
    mm.append(el("span", "ia-msg-k", "m"), el("code", "", str(JSON.stringify(ev.message || {}), 600)));
    mm.append(el("span", "ia-msg-k", "pk"), el("code", "", hx(ev.pubkey, 16, 8)));
    s.append(mm);
    if (cap && cap.flip_at != null) {
      const hexRow = (label, hex) => {
        const r = el("div", "ia-hex");
        r.append(el("span", "ia-hex-k", label));
        const bytes = str(hex, 64).match(/../g) || [];
        bytes.forEach((b, i) => {
          const at = cap.window_start + i;
          r.append(el("span", "ia-byte" + (at === cap.flip_at ? " flip" : ""), b));
        });
        return r;
      };
      const box = el("div", "ia-hexbox");
      box.append(el("div", "ia-hex-t", "캡슐 바이트 " + num(cap.window_start) + "–" + num(cap.window_start + 15) + " · 위치 " + num(cap.flip_at) + " ⊕ 0x20"));
      box.append(hexRow("보낸 캡슐", cap.orig_hex), hexRow("받은 캡슐", cap.recv_hex));
      s.append(box);
    }
    return s;
  }

  // The VM exposes verification outcomes, not signing material or per-request audit proofs.
  function renderVmVerify(d) {
    const v = d.integrity;
    const s = section("요청별 검증", v ? (v.channel === "ohttp" ? "OHTTP" : "내부 mTLS") + " · VM 실측" : "VM 판정");
    if (!v) {
      s.append(el("div", "ia-empty", d.stopped_at ? "검증 전 중단 · " + str(d.stopped_at, 60) : "처리 증거 관측 없음"));
      return s;
    }
    const tbl = el("table", "ia-eq");
    const label = { pass: "통과", block: "차단", skipped: "생략", not_reached: "미도달", error: "오류" };
    for (const [stage, title, description] of [
      ["certificate", "확인서", "요청 확인서"], ["transport", "전송", "전송 구간"],
      ["precheck", "노드", "추론 전 확인"], ["evidence", "처리 증거", "반입 시 대조"],
    ]) {
      const item = v[stage] || {};
      const value = label[item.result] || "미확인";
      const extra = item.ref || item.code || (item.codes || []).join(", ");
      eqRow(tbl, title, description, value + (extra ? " · " + str(extra, 60) : ""),
        item.result === "pass" ? true : ["block", "error"].includes(item.result) ? false : null);
    }
    const ev = v.evidence || {};
    eqRow(tbl, "모델", "모델 · 노드 키 ID", [ev.model_id, ev.node_kid].filter(Boolean).join(" · ") || "–", null);
    const steps = el("div", "ia-steps");
    if (ev.steps_total === 6 && Number.isInteger(ev.steps_passed)) {
      eqRow(tbl, "6단계", "처리 증거 검증", ev.steps_passed + " / 6", ev.result === "pass" && ev.steps_passed === 6 ? true : ev.failed_step ? false : null);
      Object.values(STEP_KO).forEach((name, i) => {
        const state = ev.failed_step === i + 1 ? "block" : i < ev.steps_passed ? "pass" : "skip";
        steps.append(el("span", "ia-step " + state, (i + 1) + " " + name));
      });
    }
    s.append(tbl, steps);
    return s;
  }

  function renderVmAudit(d) {
    const dp = d.audit || {};
    const s = section("사후 표본 감사 · DeepProve", "VM 전체 집계");
    const tbl = el("table", "ia-eq");
    const count = n => Number.isInteger(n) ? num(n) + "건" : "미관측";
    eqRow(tbl, "감사", "실행 설정", dp.available !== true ? "정보 없음" : dp.enabled ? "활성" : "비활성", null);
    eqRow(tbl, "비율", "표본 추출 설정", Number.isFinite(dp.rate) ? num(dp.rate * 100) + "%" : "미관측", null);
    eqRow(tbl, "표본", "선정 / 제외", count(dp.sampled) + " / " + count(dp.excluded), null);
    eqRow(tbl, "내보냄", "감사 자료", count(dp.exported), null);
    eqRow(tbl, "이 요청", "개별 감사 결과", "관제에서 제공하지 않음", null);
    s.append(tbl);
    return s;
  }

  function renderDiff(d) {
    if (d.received == null || d.node_output == null || d.received === d.node_output) return null;
    const ops = diff(str(d.node_output, 8000), str(d.received, 8000));
    const ins = ops.filter((o) => o[0] === "ins").length;
    const del = ops.filter((o) => o[0] === "del").length;
    const k = d.deepprove && d.deepprove.compare ? d.deepprove.compare.first_mismatch : null;
    const s = section("응답 내용의 차이", "삽입 " + ins + " · 삭제 " + del + (k != null ? " · 첫 불일치 " + num(k) + "자" : ""));
    s.classList.add("ia-full");
    const legend = el("div", "ia-legend");
    legend.append(el("span", "ia-l del", "노드 출력(서명됨)에만 있음"), el("span", "ia-l ins", "받은 응답에만 있음"));
    const pre = el("pre", "ia-text ia-diff");
    ops.forEach(([t, txt]) => pre.append(t === "eq" ? document.createTextNode(txt) : el(t === "del" ? "del" : "ins", "", txt)));
    s.append(legend, pre);
    return s;
  }

  function renderDeepProve(d) {
    if (d.vm) return renderVmAudit(d);
    const dp = d.deepprove;
    if (!dp) return null;
    const s = section("사후 표본 감사 · DeepProve", "모의 · 신뢰 모드 " + str(dp.trust_mode || "L", 2));
    const tbl = el("table", "ia-eq");
    const sampled = dp.outcome === "sampled" || dp.outcome === "forced";
    eqRow(tbl, "표본", str(dp.dp_reg_id || "-", 40), (OUTCOME_KO[dp.outcome] || str(dp.outcome, 20)) + (dp.reason ? " · " + (REASON_KO[dp.reason] || str(dp.reason, 30)) : ""), sampled ? true : null);
    eqRow(tbl, "C_M", "모델 커밋먼트", hx(dp.c_model), sampled ? true : null);
    eqRow(tbl, "C_x", "SHA-256(입력 x)", hx(dp.c_in), sampled ? true : null);
    eqRow(tbl, "C_y", "SHA-256(증명 출력 y)", hx(dp.c_out), sampled ? true : null);
    if (sampled) {
      const pending = dp.verify === "pending";
      eqRow(tbl, "π", "모의 증명", pending ? "결과 대기" : "완료", pending ? null : true);
    }
    const c = dp.compare;
    if (c) {
      eqRow(tbl, "대조", "y ≟ ŷ (받은 응답)", c.equal ? "일치 · " + num(c.proven_chars) + "자" : "첫 불일치 " + num(c.first_mismatch) + "자 · SHA-256(ŷ) " + hx(dp.c_recv, 10, 4), c.equal);
    }
    eqRow(tbl, "결과", "코드", sampled ? (dp.code ? str(dp.code, 10) + (c && !c.equal ? " · 받은 응답 불일치" : "") : "대기") : "-", sampled ? (dp.code ? (c ? c.equal : true) : null) : null);
    eqRow(tbl, "학습", "학습 사용 여부", "이 검사로는 확인할 수 없습니다.", null);
    s.append(tbl);
    return s;
  }

  function render(data, origin) {
    const host = splitPane();
    if (!host) return;
    // 같은 요청을 다시 읽으면(사후 감사 결과 대기) 열린 창의 내용만 바꾼다. 창을 새로 띄우면 여러 번 뜨는 것처럼 보인다
    const same = panel && panel.dataset.req === str(data.req_id, 64);
    const keep = same ? panel.querySelector(".ia-body")?.scrollTop || 0 : 0;
    if (!same) {
      close(false);
      panel = el("div", "ia-wrap");
      panel.setAttribute("role", "dialog");
      panel.setAttribute("aria-label", "응답 무결성 분석");
      panel.dataset.req = str(data.req_id, 64);
      panel.addEventListener("click", (e) => { if (e.target === panel) close(true); });
    }
    const card = el("div", same ? "ia-card ia-still" : "ia-card");
    const head = el("header", "ia-head");
    const title = el("div", "ia-title");
    title.append(el("b", "", "응답 무결성 분석"), el("span", "ia-req", str(data.req_id, 40)));
    const ok = data.action === "PASS";
    const verdict = el("span", "ia-badge " + (ok ? "ok" : "bad"), (ok ? "전달" : data.action === "HOLD" ? "보류" : "차단") + ((data.codes || []).length ? " · " + data.codes.slice(0, 6).join(", ") : ""));
    title.append(verdict);
    if (data.route) title.append(el("span", "ia-badge", str(data.route, 12) + (data.model ? " · " + str(data.model.name, 60) : "")));
    if (data.fail) title.append(el("span", "ia-badge bad", FAIL_KO[data.fail] || str(data.fail, 20)));
    const btns = el("div", "ia-btns");
    const min = el("button", "ia-btn", "—");
    min.type = "button";
    min.title = "접기";
    min.addEventListener("click", () => close(true));
    const x = el("button", "ia-btn", "×");
    x.type = "button";
    x.title = "닫기";
    x.addEventListener("click", () => close(true));
    btns.append(min, x);
    head.append(title, btns);
    const body = el("div", "ia-body");
    [renderHops(data), renderTexts(data), renderDiff(data), renderVerify(data), renderDeepProve(data)].forEach((n) => n && body.append(n));
    card.append(head, body);
    panel.replaceChildren(card);
    if (same) body.scrollTop = keep;
    else document.body.append(panel);
    place();
    const btn = $("openIntegrity");
    if (btn) btn.hidden = false;
    // DeepProve 모의 증명이 끝날 때까지(약 4초) 다시 읽는다
    clearTimeout(pollTimer);
    const dp = data.deepprove;
    if (dp && dp.verify === "pending" && origin) pollTimer = setTimeout(() => load(origin, data.req_id, true), 1000);
  }

  function place() {
    if (!panel) return;
    const host = splitPane();
    if (!host) return close(false);
    const r = host.getBoundingClientRect();
    Object.assign(panel.style, { left: r.left + "px", top: r.top + "px", width: r.width + "px", height: r.height + "px" });
  }

  function close(user) {
    clearTimeout(pollTimer);
    if (panel) panel.remove();
    panel = null;
    if (user) {
      const t = $("termFrame");
      if (t && !t.classList.contains("hidden")) t.focus();
    }
  }

  async function load(origin, req, quiet) {
    try {
      const r = await fetch(origin + "/test/analysis?req=" + encodeURIComponent(req), { cache: "no-store" });
      if (!r.ok) return;
      const data = await r.json();
      if (!data || typeof data !== "object" || data.req_id !== req) return;
      last = { origin, req, data };
      if (quiet && !panel) return; // 사용자가 닫았으면 다시 띄우지 않는다
      render(data, origin);
    } catch (e) {
      /* 테스트 모드 서버가 내려갔다 */
    }
  }

  window.addEventListener("message", (ev) => {
    const m = ev.data;
    if (!m || typeof m !== "object" || m.type !== "n2sf-termui:analysis") return;
    if (!FRAME_ORIGIN.test(ev.origin)) return;
    const t = $("termFrame");
    if (!t || t.contentWindow !== ev.source) return;
    const req = str(m.req, 64);
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(req)) return;
    load(ev.origin, req, false);
  });
  window.addEventListener("resize", place);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && panel) close(true); });
  // 분할 시연을 벗어나면 닫는다
  new MutationObserver(() => { if (panel && !splitPane()) close(false); }).observe(document.documentElement, { subtree: true, attributes: true, attributeFilter: ["class"] });
  document.addEventListener("DOMContentLoaded", () => {
    const btn = $("openIntegrity");
    if (btn) btn.addEventListener("click", () => { if (last) load(last.origin, last.req, false); });
  });

  window.N2SF_INTEGRITY_OVERLAY = {
    showVm(data) { last = null; render(data, null); },
    clearVm() { close(false); $("openIntegrity").hidden = true; },
    _test: { diff, tokens },
  };
})();
