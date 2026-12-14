const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { runInNewContext } = require("node:vm");

const source = readFileSync(join(__dirname, "../ui/vm_analysis.js"), "utf8");
const tick = () => new Promise(resolve => setImmediate(resolve));
const id = "abcdef123456";

function setup(lookup = async request => ({ decision: { request } })) {
  let selected = id;
  const shown = [], timers = new Map();
  let next = 0;
  const button = { addEventListener(event, cb) { this[event] = cb; } };
  const window = {
    N2SF_INTEGRITY_OVERLAY: {
      showVm(data) { shown.push(data); button.hidden = false; },
      clearVm() { button.hidden = true; },
    },
    vmAnalysisData: (s, d) => d.request === s.id ? d.request : null,
    __TAURI__: { core: { async invoke(cmd, args) {
      if (cmd === "vm_integrity") return lookup(args.request);
      assert.equal(cmd, "vm_panel_selection");
      return args.detailed ? { id: selected } : selected;
    } } },
  };
  const document = { addEventListener(_, cb) { cb(); }, getElementById() { return button; } };
  runInNewContext(source, {
    window, document,
    setTimeout(cb) { timers.set(++next, cb); return next; },
    clearTimeout(n) { timers.delete(n); },
  });
  return {
    button, shown, set: window.vmAnalysis.setActive, select: value => { selected = value; },
    async poll() {
      const callbacks = [...timers.values()];
      timers.clear();
      for (const fn of callbacks) fn();
      await tick();
    },
  };
}

test("같은 요청은 한 번만 열고 사용자가 다시 열거나 로그아웃하면 상태가 바뀐다", async () => {
  const s = setup();
  s.set(true);
  await tick();
  await s.poll();
  assert.deepEqual(s.shown, [id]);
  s.button.click();
  await tick();
  assert.deepEqual(s.shown, [id, id]);
  s.select(null);
  for (let i = 0; i < 3; i++) await s.poll();
  assert.equal(s.button.hidden, true);
  s.button.click();
  await tick();
  assert.equal(s.shown.length, 2);
});

test("단말 조회가 한두 번 비어도 같은 요청의 창을 닫았다가 다시 띄우지 않는다", async () => {
  const s = setup();
  s.set(true);
  await tick();
  await s.poll();
  assert.deepEqual(s.shown, [id]);
  for (let round = 0; round < 3; round++) {
    s.select(null);
    await s.poll();
    await s.poll();
    s.select(id);
    await s.poll();
  }
  assert.deepEqual(s.shown, [id]);
  assert.equal(s.button.hidden, false);
});

test("관리망 조회 중 다른 질의를 선택하면 이전 판정이 늦게 도착해도 열지 않는다", async () => {
  let complete;
  const next = "123456abcdef";
  const s = setup(request => request === id ? new Promise(resolve => { complete = resolve; }) : { decision: { request } });
  s.set(true);
  await tick();
  s.select(next);
  await s.poll();
  complete({ decision: { request: id } });
  await tick();
  assert.deepEqual(s.shown, [next]);
});

test("탭 이탈은 대기 중인 결과 조회를 무효화한다", async () => {
  let complete;
  const s = setup(() => new Promise(resolve => { complete = resolve; }));
  s.set(true);
  await tick();
  s.set(false);
  complete({ decision: { request: id } });
  await tick();
  assert.deepEqual(s.shown, []);
  assert.equal(s.button.hidden, true);
});

test("없는 판정은 임의의 최신 요청으로 바꾸지 않고 재조회할 수 있다", async () => {
  let available = false;
  const s = setup(request => available ? { decision: { request } } : null);
  s.set(true);
  await tick();
  for (let i = 0; i < 4; i++) await s.poll();
  assert.deepEqual(s.shown, []);
  assert.equal(s.button.hidden, false);
  assert.match(s.button.textContent, /다시 조회/);
  available = true;
  s.button.click();
  await tick();
  assert.deepEqual(s.shown, [id]);
});
