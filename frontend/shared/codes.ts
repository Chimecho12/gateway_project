// 판정 코드 사전 조회. 자료는 backend/common/codes.py 에서 만든 생성물(generated/verdict_codes.json)만 쓴다.
import raw from "./generated/verdict_codes.json";
import type { VerdictCodes } from "./types/generated";

export type CodeInfo = VerdictCodes["codes"][number];
export type Tone = "ok" | "warn" | "bad" | "idle" | "info";

export const CONTROL_TBD = "부록 1 확인 필요";

const ACTIONS = new Set(["PASS", "BLOCK", "HOLD", "RECORD"]);

/** 생성물이 사전 형식(DR-SCH-10)을 따르는지 기동 때 한 번 확인한다. 어긋나면 화면을 그리지 않는다. */
export function parseDictionary(value: unknown): VerdictCodes {
  const v = value as Partial<VerdictCodes> | null;
  if (!v || v.dictionary_version !== "1" || !Array.isArray(v.codes) || !Array.isArray(v.retired) || !Array.isArray(v.confirmed_controls)) {
    throw new Error("판정 코드 사전 형식이 아니다");
  }
  for (const c of v.codes) {
    if (typeof c.code !== "string" || typeof c.meaning !== "string" || typeof c.control_id !== "string" || !ACTIONS.has(c.action)) {
      throw new Error(`판정 코드 항목 형식이 아니다: ${String(c.code)}`);
    }
  }
  return v as VerdictCodes;
}

export const DICTIONARY: VerdictCodes = parseDictionary(raw);
const BY_CODE = new Map(DICTIONARY.codes.map((c) => [c.code, c]));
const RETIRED = new Map(DICTIONARY.retired.map((r) => [r.code, r.replaced_by]));

export function codeInfo(code: string): CodeInfo | undefined {
  return BY_CODE.get(code);
}

export function retiredTo(code: string): string | null | undefined {
  return RETIRED.get(code);
}

export function toneOfAction(action: string | null | undefined): Tone {
  switch (action) {
    case "PASS":
      return "ok";
    case "BLOCK":
      return "bad";
    case "HOLD":
      return "warn";
    case "RECORD":
      return "info";
    default:
      return "idle";
  }
}

export function toneOfCode(code: string): Tone {
  return toneOfAction(codeInfo(code)?.action);
}

export function toneOfResult(result: string | null | undefined): Tone {
  switch (result) {
    case "pass":
      return "ok";
    case "block":
    case "error":
      return "bad";
    case "hold":
      return "warn";
    default:
      return "idle";
  }
}

export function toneOfHealth(health: string | null | undefined): Tone {
  return health === "ok" ? "ok" : health === "warn" ? "warn" : health === "bad" ? "bad" : "idle";
}

export const RESULT_LABEL: Record<string, string> = {
  pass: "통과",
  block: "차단",
  hold: "보류",
  skipped: "건너뜀",
  unknown: "미확인",
  error: "오류",
  not_reached: "도달 안 함",
};

export const ACTION_LABEL: Record<string, string> = { PASS: "허용", BLOCK: "차단", HOLD: "보류", RECORD: "기록" };
