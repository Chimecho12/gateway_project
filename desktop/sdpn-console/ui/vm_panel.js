// 별도 WebView2의 위치와 분석창의 활성 상태를 맞춘다. 로그인·첨부·전송은 단말이 처리한다.
window.createVmPanel = function createVmPanel(invoke, $) {
  "use strict";
  const slot = $("vmPanelSlot");
  const status = $("vmPanelStatus");
  let split = false, online = false, input = true;
  // 실행기를 새로 고쳐도 이전 네이티브 패널이 남을 수 있으므로 첫 상태는 항상 동기화한다.
  let last, running = null, dirty = false, reload = false;

  function bounds() {
    if (!split || !input || !online) return null;
    const { x, y, width, height } = slot.getBoundingClientRect();
    if (width < 1 || height < 1) return null;
    return { x, y, width, height };
  }

  // 생성 응답이 늦어도 마지막 탭과 크기가 적용되도록 한 번에 한 명령만 보낸다.
  async function flush() {
    while (dirty) {
      dirty = false;
      const rect = bounds();
      const key = rect && JSON.stringify(rect);
      const refresh = Boolean(rect && reload);
      if (key === last && !refresh) {
        window.vmAnalysis?.setActive(Boolean(rect));
        continue;
      }
      if (rect) reload = false;
      try {
        await invoke("vm_terminal_panel", { bounds: rect, reload: refresh });
        last = key;
        if (rect && online) status.textContent = "";
        window.vmAnalysis?.setActive(Boolean(rect && split && input && online && !reload));
      } catch (error) {
        window.vmAnalysis?.setActive(false);
        last = undefined;
        status.textContent = "단말을 표시하지 못했습니다. 새로고침하거나 별도 창을 열어 주세요.";
        console.warn("업무 단말 패널", error);
      }
    }
  }

  function sync() {
    if (!split || !input || !online || reload) window.vmAnalysis?.setActive(false);
    dirty = true;
    if (!running) {
      running = Promise.resolve().then(flush).finally(() => {
        running = null;
        if (dirty) return sync();
      });
    }
    return running;
  }

  function selectInput(active) {
    input = active;
    for (const [id, selected] of [["vmInputTab", input], ["vmChecksTab", !input]]) {
      $(id).classList.toggle("active", selected);
      $(id).setAttribute("aria-pressed", String(selected));
    }
    slot.hidden = !input;
    $("vmChecksPane").hidden = input;
    $("vmReload").disabled = !online || !input;
    sync();
  }
  $("vmInputTab").addEventListener("click", () => selectInput(true));
  $("vmChecksTab").addEventListener("click", () => selectInput(false));
  $("vmReload").addEventListener("click", () => { reload = true; sync(); });
  const resize = new ResizeObserver(() => { if (split) sync(); });
  resize.observe(slot);
  resize.observe($("banner"));
  window.addEventListener("resize", () => { if (split) sync(); });
  return {
    setSplit(active) {
      split = active;
      return sync();
    },
    setOnline(available) {
      if (online && !available) reload = true;
      online = available;
      $("vmReload").disabled = !online || !input;
      if (!online) status.textContent = "업무 단말 연결을 기다리고 있습니다. 연결 상태에서 단말을 확인해 주세요.";
      return sync();
    },
  };
};
