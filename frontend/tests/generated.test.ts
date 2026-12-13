// 생성물이 원본과 같은지(스키마 → 타입, 판정 코드 사전 → 화면 자료)와 화면 문구의 주장 수위(NFR-POL-06).
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { CLAIMS, overclaims } from "../shared/claims";
import { DICTIONARY } from "../shared/codes";

const FRONTEND = resolve(import.meta.dirname, "..");

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return name === "generated" ? [] : walk(p);
    return /\.(tsx?|html|css)$/.test(name) ? [p] : [];
  });
}

describe("생성물", () => {
  it("JSON Schema 에서 만든 타입이 최신이다", () => {
    const out = execFileSync(process.execPath, [join(FRONTEND, "scripts", "gen-types.mjs"), "--check"], { cwd: FRONTEND, encoding: "utf-8" });
    expect(out).toContain("스키마와 같다");
  });

  it("판정 코드 자료는 사전 형식이고 원문 확인된 통제 외에는 '부록 1 확인 필요'다", () => {
    const confirmed = new Set<string>(DICTIONARY.confirmed_controls.map((c) => c.control_id));
    for (const c of DICTIONARY.codes) {
      if (c.control_id === "-" || c.control_id === "부록 1 확인 필요") continue;
      expect(confirmed.has(c.control_id), `${c.code} ${c.control_id}`).toBe(true);
    }
  });
});

describe("주장 수위", () => {
  it("화면 소스에 근거를 넘는 표현이 없다", () => {
    const files = ["shared", "admin", "pathctl", "termui"].flatMap((d) => walk(join(FRONTEND, d))).filter((p) => !p.endsWith("claims.ts"));
    expect(files.length).toBeGreaterThan(20);
    const hits = files.flatMap((p) => overclaims(readFileSync(p, "utf-8")).map((w) => `${p}: ${w}`));
    expect(hits).toEqual([]);
    expect(Object.values(CLAIMS).flatMap(overclaims)).toEqual([]);
  });

  it("변형 표현도 정규식으로 잡는다", () => {
    expect(overclaims("요청을 막아 준다")).not.toEqual([]);
    expect(overclaims("기밀성을 보장한다")).not.toEqual([]);
    expect(overclaims("완벽하게 숨긴다")).not.toEqual([]);
    expect(overclaims("전부 탐지")).not.toEqual([]);
    expect(overclaims("보장하지 않는다")).toEqual([]);
  });

  it.each(["연결을 끊는다", "연결을 끊어 준다", "익명성 유지"])("같은 문장에 조건을 요구한다 (%s)", (claim) => {
    expect(overclaims(claim)).not.toEqual([]);
    expect(overclaims(`조건 C1~C4 적용. ${claim}`)).not.toEqual([]);
    expect(overclaims(`조건 C1~C4 아래에서 ${claim}`)).toEqual([]);
  });
});
