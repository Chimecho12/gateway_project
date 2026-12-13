const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { runInNewContext } = require("node:vm");

const window = {};
runInNewContext(readFileSync(join(__dirname, "../ui/vm_analysis_data.js"), "utf8"), { window });
const convert = window.vmAnalysisData;
const request = "012345abcdef";
const audit = { available: true, enabled: true, sampled: 5, exported: 3, excluded: 2, rate: 0.2 };
const selection = { id: request + "…", action: "PASS", question: "질의 🔎", answer: "답", docs: ["D-1001", "D-1002"] };

function decision(stop) {
  const names = ["auth", "posture", "format", "dlp", "certificate", "send", "import", "deliver"];
  const stages = names.map((stage, i) => ({
    stage, result: stop === stage ? "block" : stop && i > names.indexOf(stop) ? "not_reached" : "pass",
    latency_ms: stage === "send" ? 135.4 : 0,
  }));
  return {
    request, route: "ext-ai", action: stop ? "BLOCK" : "PASS", stages,
    integrity: { channel: "ohttp", transport: { result: "pass" }, precheck: { result: "pass" },
      evidence: { model_id: "gpt2", steps_passed: 6, steps_total: 6 } },
  };
}

test("공개 요청은 해당 단말의 질의·응답과 실제 경로만 사용한다", () => {
  const d = decision();
  const x = convert(selection, d, audit);
  assert.equal(x.vm, true);
  assert.equal(x.req_id, request);
  assert.equal(x.prompt.chars, 4);
  assert.deepEqual(Array.from(x.prompt.attachments, a => a.name), selection.docs);
  assert.equal(x.received, selection.answer);
  assert.equal(x.delivered, true);
  assert.equal(x.model.backend, "실제 VM");
  assert.equal(x.hops.length, 6);
  assert.ok(x.hops.every(h => h.state === "ok"));
  assert.equal(x.hops[2].label, "OHTTP 릴레이");
  assert.equal(x.hops[2].sub, "송신 135.4 ms");
  assert.equal(x.hops[3].ms, undefined);
  assert.equal(x.integrity, d.integrity);
  assert.equal(x.audit, audit);
});

test("내부 전환 경로는 희망 목적지와 구분하고 모의 모델을 표시한다", () => {
  const d = decision();
  d.requested = "ext-ai";
  d.route = "int-ai";
  d.integrity.channel = "internal";
  d.integrity.evidence.model_id = "mock-llm-1";
  const x = convert({ ...selection, id: request }, d, audit);
  assert.equal(x.route, "int-ai");
  assert.equal(x.hops[2].label, "내부 mTLS");
  assert.equal(x.hops[3].label, "내부 AI");
  assert.equal(x.model.backend, "mock");
});

test("송신 전 차단은 희망 목적지를 실제 경로로 표시하지 않는다", () => {
  const d = decision("dlp");
  d.integrity = null;
  d.codes = ["B-GRD"];
  const x = convert({ ...selection, action: "BLOCK" }, d, audit);
  assert.equal(x.stopped_at, "dlp");
  assert.equal(x.route, null);
  assert.equal(x.model, null);
  assert.equal(x.received, null);
  assert.deepEqual(Array.from(x.hops, h => h.state), ["ok", "block", "skip"]);
});

test("노드 사전 확인 실패와 응답 반입 실패를 구분한다", () => {
  const d = decision("send");
  d.integrity.precheck.result = "block";
  d.integrity.evidence = null;
  const blocked = { ...selection, action: "BLOCK" };
  const x = convert(blocked, d, audit);
  assert.deepEqual(Array.from(x.hops, h => h.state), ["ok", "ok", "ok", "block", "skip", "skip"]);
  assert.equal(x.model, null);
  const y = convert(blocked, decision("import"), audit);
  assert.equal(y.hops[4].state, "block");
  assert.equal(y.received, null);
  assert.equal(y.delivered, false);
});

test("다른 요청·판정 및 미관측 단계를 성공으로 보이지 않는다", () => {
  const d = decision();
  assert.equal(convert({ ...selection, id: "456789abcdef" }, d, audit), null);
  assert.equal(convert({ ...selection, action: "BLOCK" }, d, audit), null);
  d.stages = [];
  d.integrity = null;
  const x = convert(selection, d, audit);
  assert.ok(x.hops.every(h => h.state === "skip"));
  assert.equal(x.received, null);
});
