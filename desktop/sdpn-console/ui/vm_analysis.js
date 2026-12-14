// VM 단말은 iframe과 별개인 WebView다. 관제의 최신 행이 아니라 단말에 표시된 요청만 따른다.
(() => {
  "use strict";
  const overlay = window.N2SF_INTEGRITY_OVERLAY;
  const button = () => document.getElementById("openIntegrity");
  const invoke = (command, args) => window.__TAURI__.core.invoke(command, args);
  // 단말 조회는 2초 안에 답이 없어도 비어 있다고 돌아온다. 한 번 비었다고 창을 닫으면 다음 조회에서 같은 창이 다시 뜬다
  const MISSES_TO_CLEAR = 3;
  let active = false, generation = 0, selected = null, misses = 0, timer;

  function reset(id) {
    generation++;
    selected = id;
    misses = 0;
    overlay.clearVm();
    button().textContent = "무결성 분석";
  }

  async function open(id, version) {
    const current = () => active && version === generation && selected === id;
    // 완료 응답보다 관리망 판정이 조금 늦게 도착할 수 있다.
    for (const delay of [0, 300, 700, 1500]) {
      if (delay) await new Promise(resolve => setTimeout(resolve, delay));
      if (!current()) return;
      try {
        const row = await invoke("vm_integrity", { request: id });
        if (!row || !current()) continue;
        const selection = await invoke("vm_panel_selection", { detailed: true });
        if (!current() || selection?.id !== id) return;
        const data = window.vmAnalysisData(selection, row.decision, row.audit);
        if (data) {
          button().textContent = "무결성 분석";
          overlay.showVm(data);
          return;
        }
      } catch { /* 재시도 후 수동 조회를 제공한다. */ }
    }
    if (current()) {
      button().textContent = "판정 미확인 · 다시 조회";
      button().hidden = false;
    }
  }

  async function poll() {
    const version = generation;
    let id = null;
    try {
      const ref = await invoke("vm_panel_selection", { detailed: false });
      if (typeof ref === "string" && /^[a-f0-9]{12}$/.test(ref)) id = ref;
    } catch { /* 로그아웃, 연결 해제, 새로고침 시 이전 질의도 지운다. */ }
    if (!active || version !== generation) return;
    misses = id === null && selected !== null ? misses + 1 : 0;
    if (id !== selected && (id !== null || misses >= MISSES_TO_CLEAR)) {
      reset(id);
      if (id) void open(id, generation);
    }
    timer = setTimeout(poll, 400);
  }

  document.addEventListener("DOMContentLoaded", () => {
    button().addEventListener("click", () => {
      if (active && selected) void open(selected, generation);
    });
  });
  window.vmAnalysis = {
    setActive(enabled) {
      if (active === enabled) return;
      active = enabled;
      clearTimeout(timer);
      reset(null);
      if (active) void poll();
    },
  };
})();
