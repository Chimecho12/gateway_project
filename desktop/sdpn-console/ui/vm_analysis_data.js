// 단말에서 선택한 질의에 같은 요청의 실측 판정만 결합한다. 감사 집계는 요청별 증거와 분리한다.
(() => {
  "use strict";

  function state(result) {
    if (result === "pass") return "ok";
    if (["block", "hold", "error"].includes(result)) return "block";
    return "skip";
  }

  window.vmAnalysisData = function (selection, decision, audit) {
    const d = decision;
    const id = typeof selection?.id === "string" ? selection.id.replace(/…$/, "") : null;
    if (!id || d?.request !== id || selection.action !== d.action) return null;

    const stages = Array.isArray(d.stages) ? d.stages : [];
    const stopped = stages.find(s => state(s.result) === "block")?.stage || null;
    const result = name => stages.find(s => s.stage === name)?.result;
    const send = stages.find(s => s.stage === "send");
    const iv = d.integrity || null;
    const ev = iv?.evidence;
    // 송신 전 차단에도 route에 희망 목적지가 남을 수 있다.
    const tried = state(send?.result) !== "skip";
    const route = tried && ["ext-ai", "int-ai"].includes(d.route) ? d.route : null;
    const sent = send?.result === "pass";
    const delivered = sent && d.action === "PASS" && result("deliver") === "pass";
    const model = sent && typeof ev?.model_id === "string" && ev.model_id ? {
      name: ev.model_id, backend: ev.model_id.startsWith("mock-") ? "mock" : "실제 VM",
    } : null;

    const gate = ["auth", "posture", "format", "dlp", "certificate"];
    const gateState = gate.includes(stopped) ? "block"
      : gate.every(name => result(name) === "pass") ? "ok" : "skip";
    const hops = [
      { label: "업무 단말", sub: d.terminal, state: state(result("auth")) },
      { label: "게이트웨이", sub: "인증 · 등급 · DLP · SDPN", state: gateState },
    ];
    if (route) {
      const path = iv?.channel === "ohttp" ? "OHTTP 릴레이" : iv?.channel === "internal" ? "내부 mTLS" : "송신";
      const ms = send.latency_ms;
      hops.push({
        label: path, sub: Number.isFinite(ms) ? "송신 " + ms.toFixed(1) + " ms" : "",
        state: state(iv?.transport?.result || send.result),
      }, {
        label: route === "ext-ai" ? "외부 AI" : "내부 AI", sub: model?.name,
        state: sent ? "ok" : state(iv?.precheck?.result),
      }, {
        label: "응답 검증", sub: Number.isInteger(ev?.steps_passed) && Number.isInteger(ev.steps_total)
          ? "처리 증거 " + ev.steps_passed + "/" + ev.steps_total : "",
        state: sent ? state(result("import")) : "skip",
      });
    }
    hops.push({ label: "단말 전달", sub: "", state: delivered ? "ok" : state(result("deliver")) === "block" ? "block" : "skip" });

    const text = typeof selection.question === "string" ? selection.question : "";
    const docs = Array.isArray(selection.docs) ? selection.docs : [];
    return {
      vm: true, req_id: id, action: d.action, codes: d.codes || [], route, hops,
      prompt: { text, chars: Array.from(text).length, attachments: docs.map(name => ({ name })) },
      model, delivered, received: delivered ? selection.answer ?? null : null, stopped_at: stopped,
      integrity: iv, audit,
    };
  };
})();
