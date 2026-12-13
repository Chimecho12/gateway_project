const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { runInNewContext } = require("node:vm");

const source = readFileSync(join(__dirname, "../ui/vm_panel.js"), "utf8");
const tick = () => new Promise(resolve => setImmediate(resolve));

function setup(onCommand) {
  const rect = { x: 1, y: 128, width: 370, height: 760 };
  const buttons = new Map(), calls = [];
  const element = id => {
    if (!buttons.has(id)) buttons.set(id, {
      classList: { toggle() {} }, setAttribute() {},
      addEventListener(event, fn) { this[event] = fn; },
      getBoundingClientRect() { return rect; },
    });
    return buttons.get(id);
  };
  const window = { addEventListener(event, fn) { this[event] = fn; } };
  runInNewContext(source, { window, ResizeObserver: class { observe() {} } });
  const panel = window.createVmPanel(async (name, args) => {
    assert.equal(name, "vm_terminal_panel");
    calls.push(structuredClone(args));
    if (onCommand) await onCommand(args);
  }, element);
  return { panel, element, calls, rect, window };
}

test("단말 연결 전에 패널을 열지 않고 재연결 때만 다시 읽는다", async () => {
  const { panel, calls, rect } = setup();
  await panel.setSplit(true);
  await panel.setOnline(false);
  assert.deepEqual(calls, [{ bounds: null, reload: false }]);
  await panel.setOnline(true);
  await panel.setOnline(true);
  assert.deepEqual(calls[1], { bounds: rect, reload: false });
  assert.equal(calls.length, 2);
  await panel.setOnline(false);
  await panel.setOnline(true);
  assert.deepEqual(calls.slice(2), [{ bounds: null, reload: false }, { bounds: rect, reload: true }]);
});

test("탭 전환과 크기 변경은 작성 중인 단말을 새로 고치지 않는다", async () => {
  const { panel, element, calls, rect, window } = setup();
  await panel.setOnline(true);
  await panel.setSplit(true);
  element("vmChecksTab").click();
  await tick();
  assert.equal(calls.at(-1).bounds, null);
  element("vmInputTab").click();
  await tick();
  assert.deepEqual(calls.at(-1), { bounds: rect, reload: false });
  rect.width = 321.5;
  window.resize();
  await tick();
  assert.deepEqual(calls.at(-1), { bounds: rect, reload: false });
  element("vmReload").click();
  await tick();
  assert.deepEqual(calls.at(-1), { bounds: rect, reload: true });
});

test("생성 도중 관제로 돌아가면 생성 응답 뒤 패널을 숨긴다", async () => {
  let finish;
  const created = new Promise(resolve => { finish = resolve; });
  const { panel, calls } = setup(args => args.bounds ? created : undefined);
  await panel.setOnline(true);
  const opening = panel.setSplit(true);
  await tick();
  const closing = panel.setSplit(false);
  finish();
  await Promise.all([opening, closing]);
  assert.deepEqual(calls.map(c => Boolean(c.bounds)), [false, true, false]);
});
