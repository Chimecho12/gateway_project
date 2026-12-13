// 업무 단말 첨부 문서 열람 창(앱 창 전체를 덮는 플로팅 창).
//
// 업무 단말 화면(테스트 모드 /termui/, lab/tools/test_mode_termui.html)은 좌측 좁은 패널의 iframe(루프백 출처)에 뜬다.
// 그 안에서 문서를 열면 패널 크기에 갇히므로, 단말이 구조화한 문서 데이터를 postMessage 로 넘기고 이 앱 창이 그린다.
//   단말 → 앱  {type:"n2sf-termui:hello"}                 앱 → 단말 {type:"n2sf-host:hello", features:["doc-viewer"]}
//   단말 → 앱  {type:"n2sf-termui:doc", doc}             앱 → 단말 {type:"n2sf-host:doc-action", id, action:"attach"|"remove"|"closed"}
// 받아들이는 쪽: 이 문서 안 iframe 의 창이 보낸 메시지이고 출처가 http://127.0.0.1:포트 또는 http://localhost:포트 일 때만.
// 문서 데이터는 신뢰하지 않는다: 모든 글은 textContent 로만 넣고(HTML 로 해석하지 않는다) 길이·개수를 자른다.
(() => {
  "use strict";
  const FRAME_ORIGIN = /^http:\/\/(127\.0\.0\.1|localhost):\d{1,5}$/;
  const GRADE_NAME = { O: "공개", S: "민감", C: "기밀" };
  const LIM = { raw: 200000, text: 20000, blocks: 4000, rows: 3000, cols: 60, items: 500, segs: 400, cover: 30, actions: 3 };
  let open = null; // { frame, origin, id, watch }
  let overlay = null;

  const str = (v, n) => (typeof v === "string" ? v : v == null ? "" : String(v)).slice(0, n || LIM.text);
  const arr = (v, n) => (Array.isArray(v) ? v.slice(0, n) : []);
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function fmt(n) {
    const x = Number(n);
    return (Number.isFinite(x) ? x : 0).toLocaleString("ko-KR") + "자";
  }
  function frameOf(source) {
    for (const f of document.querySelectorAll("iframe")) if (f.contentWindow === source) return f;
    return null;
  }

  // 글 조각 [글, ""|"b"|"c"] → 굵게·코드·글
  function segs(parent, list) {
    for (const s of arr(list, LIM.segs)) {
      const t = str(Array.isArray(s) ? s[0] : s);
      const st = Array.isArray(s) ? s[1] : "";
      parent.append(st === "b" ? el("strong", "", t) : st === "c" ? el("code", "", t) : document.createTextNode(t));
    }
    return parent;
  }
  function renderBlocks(blocks) {
    const root = el("div", "dv-docbody");
    for (const b of arr(blocks, LIM.blocks)) {
      if (!b || typeof b !== "object") continue;
      if (b.t === "h") {
        const n = Math.max(1, Math.min(4, Number(b.n) || 3));
        root.append(segs(el("h" + (n + 1), "dv-h dv-h" + n), b.s));
      } else if (b.t === "p") root.append(segs(el("p", "dv-p"), b.s));
      else if (b.t === "ul" || b.t === "ol") {
        const l = el(b.t, "dv-list");
        const start = Number(b.start);
        if (b.t === "ol" && start > 1 && start < 100000) l.start = start;
        for (const it of arr(b.items, LIM.items)) l.append(segs(el("li"), it));
        root.append(l);
      } else if (b.t === "table") {
        const nums = arr(b.num, LIM.cols);
        const totals = arr(b.total, LIM.rows);
        const table = el("table", "dv-table");
        const tr = el("tr");
        arr(b.head, LIM.cols).forEach((c, i) => tr.append(segs(el("th", nums[i] === true ? "num" : ""), c)));
        const thead = el("thead");
        thead.append(tr);
        const tbody = el("tbody");
        arr(b.rows, LIM.rows).forEach((r, ri) => {
          const row = el("tr", totals.includes(ri) ? "total" : "");
          arr(r, LIM.cols).forEach((c, i) => row.append(segs(el("td", nums[i] === true ? "num" : ""), c)));
          tbody.append(row);
        });
        table.append(thead, tbody);
        const wrap = el("div", "dv-tablewrap");
        wrap.append(table);
        root.append(wrap);
      } else if (b.t === "pre") root.append(el("pre", "dv-pre", str(b.text)));
      else if (b.t === "hr") root.append(el("hr", "dv-hr"));
    }
    if (!root.childNodes.length) root.append(el("p", "dv-p", "표시할 본문이 없습니다."));
    return root;
  }

  function ensureOverlay() {
    if (overlay) return overlay;
    overlay = el("div", "dv-overlay");
    overlay.hidden = true;
    overlay.addEventListener("mousedown", (ev) => { if (ev.target === overlay) close("closed"); });
    document.body.append(overlay);
    return overlay;
  }
  // 앱 타이틀바(창 이동·최소화·닫기)는 덮지 않는다
  function placeOverlay() {
    const bar = document.getElementById("titlebar");
    const top = bar ? Math.max(0, Math.round(bar.getBoundingClientRect().bottom)) : 0;
    overlay.style.top = top + "px";
  }
  function focusables() {
    return Array.from(overlay.querySelectorAll("button:not([disabled]), [tabindex='0']")).filter((e) => e.offsetParent !== null);
  }
  function onKey(ev) {
    if (!open) return;
    if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      close("closed");
    } else if (ev.key === "Tab") {
      const items = focusables();
      if (!items.length) return;
      const first = items[0];
      const last = items[items.length - 1];
      if (!overlay.contains(document.activeElement)) { ev.preventDefault(); first.focus(); }
      else if (ev.shiftKey && document.activeElement === first) { ev.preventDefault(); last.focus(); }
      else if (!ev.shiftKey && document.activeElement === last) { ev.preventDefault(); first.focus(); }
    }
  }
  function close(action) {
    if (!open) return;
    const o = open;
    open = null;
    o.watch.disconnect();
    window.removeEventListener("resize", placeOverlay);
    document.removeEventListener("keydown", onKey, true);
    overlay.hidden = true;
    overlay.replaceChildren();
    // 포커스를 단말 화면으로 돌려 준 뒤 알린다(단말이 열기 전 자리로 포커스를 옮긴다)
    if (o.frame.isConnected && !o.frame.classList.contains("hidden")) o.frame.focus();
    try {
      o.frame.contentWindow.postMessage({ type: "n2sf-host:doc-action", id: o.id, action }, o.origin);
    } catch (e) {
      /* 단말 화면이 이미 바뀌었다 */
    }
  }

  function show(frame, origin, doc) {
    if (open) close("closed");
    const grade = Object.prototype.hasOwnProperty.call(GRADE_NAME, doc.grade) ? doc.grade : null;
    const id = str(doc.id, 80);
    ensureOverlay();

    const card = el("div", "dv-card");
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-modal", "true");
    card.setAttribute("aria-labelledby", "dvTitle");

    const head = el("header", "dv-head");
    const titles = el("div", "dv-titles");
    const title = el("h2", "dv-title", str(doc.title, 300) || str(doc.name, 200));
    title.id = "dvTitle";
    titles.append(title, el("span", "dv-file", str(doc.name, 200) + " · " + fmt(doc.chars) + (doc.truncated === true ? " 문서 앞부분만 첨부됩니다." : "") + " · 업무 단말 첨부"));
    const x = el("button", "dv-x", "×");
    x.type = "button";
    x.setAttribute("aria-label", "열람 창 닫기");
    x.addEventListener("click", () => close("closed"));
    head.append(el("span", "dv-g dv-g-" + (grade || "U"), grade || "?"), titles, x);

    const aside = el("aside", "dv-aside");
    const sec = (name, ...kids) => {
      const s = el("section", "dv-sec");
      s.append(el("h3", "dv-sec-title", name), ...kids);
      return s;
    };
    const verdict = el("div", "dv-verdict dv-verdict-" + (grade || "U"));
    if (grade) verdict.append(el("b", "", grade + " 등급 · " + GRADE_NAME[grade]), str(doc.basis, 500));
    else verdict.append(el("b", "", "판정 전"), "전송하면 게이트웨이가 문서 표지와 내용을 확인해 등급을 정합니다.");
    aside.append(sec("첨부 문서 보안 등급", verdict));
    const cover = arr(doc.cover, LIM.cover).filter((c) => Array.isArray(c));
    if (cover.length) {
      const dl = el("dl", "dv-dl");
      for (const [k, v] of cover) dl.append(el("dt", "", str(k, 40)), el("dd", str(k, 40) === "보안등급" ? "strong" : "", str(v, 500)));
      aside.append(sec("문서 표지", dl));
    }
    const info = el("dl", "dv-dl");
    for (const [k, v] of [["형식", doc.kindName], ["구성", doc.stats], ["분량", fmt(doc.chars)], ["출처", doc.source], ["상태", doc.context]]) {
      if (v) info.append(el("dt", "", k), el("dd", "", str(v, 120)));
    }
    aside.append(sec("문서 정보", info));

    const main = el("section", "dv-doc");
    const tabs = el("div", "dv-tabs");
    tabs.setAttribute("role", "tablist");
    tabs.setAttribute("aria-label", "보기 방식");
    const body = el("div", "dv-body");
    body.tabIndex = 0;
    body.setAttribute("role", "tabpanel");
    const raw = str(doc.raw, LIM.raw);
    const views = [["문서 보기", () => renderBlocks(doc.blocks)], ["텍스트 보기", () => el("pre", "dv-raw", raw)]];
    const tabBtns = views.map(([name, make], i) => {
      const t = el("button", "dv-tab", name);
      t.type = "button";
      t.setAttribute("role", "tab");
      t.addEventListener("click", () => {
        tabBtns.forEach((b, j) => b.setAttribute("aria-selected", String(i === j)));
        body.replaceChildren(make());
        body.scrollTop = 0;
      });
      return t;
    });
    tabs.append(...tabBtns);
    main.append(tabs, body);
    tabBtns[0].click();

    const wrap = el("div", "dv-main");
    wrap.append(aside, main);

    const foot = el("footer", "dv-foot");
    foot.append(el("span", "dv-hint", "읽기 전용입니다. Esc 키를 누르면 닫힙니다."));
    for (const a of arr(doc.actions, LIM.actions)) {
      if (!a || (a.id !== "attach" && a.id !== "remove")) continue;
      const b = el("button", "dv-btn" + (a.primary === true ? " primary" : ""), str(a.label, 40));
      b.type = "button";
      b.disabled = a.disabled === true;
      if (a.reason) b.title = str(a.reason, 200);
      b.addEventListener("click", () => close(a.id));
      foot.append(b);
    }
    const done = el("button", "dv-btn", "닫기");
    done.type = "button";
    done.addEventListener("click", () => close("closed"));
    foot.append(done);

    card.append(head, wrap, foot);
    overlay.replaceChildren(card);
    placeOverlay();
    overlay.hidden = false;

    // 단말 화면이 숨겨지거나 다른 주소로 바뀌면(모드 전환 등) 창을 닫는다
    const watch = new MutationObserver(() => {
      if (!frame.isConnected || frame.classList.contains("hidden") || !frame.src.startsWith(origin)) close("closed");
    });
    watch.observe(frame, { attributes: true, attributeFilter: ["class", "src", "hidden"] });
    open = { frame, origin, id, watch };
    window.addEventListener("resize", placeOverlay);
    document.addEventListener("keydown", onKey, true);
    x.focus();
  }

  window.addEventListener("message", (ev) => {
    const m = ev.data;
    if (!m || typeof m !== "object" || typeof m.type !== "string" || !m.type.startsWith("n2sf-termui:")) return;
    if (!FRAME_ORIGIN.test(ev.origin)) return;
    const frame = frameOf(ev.source);
    if (!frame) return;
    if (m.type === "n2sf-termui:hello") {
      const extra = Array.isArray(window.N2SF_HOST_FEATURES) ? window.N2SF_HOST_FEATURES : []; // integrity_overlay.js 가 "analysis" 를 더한다
      ev.source.postMessage({ type: "n2sf-host:hello", features: ["doc-viewer", ...extra], v: 1 }, ev.origin);
    } else if (m.type === "n2sf-termui:doc" && m.doc && typeof m.doc === "object") {
      show(frame, ev.origin, m.doc);
    }
  });
})();
