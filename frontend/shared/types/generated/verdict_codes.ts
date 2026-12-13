/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/verdict_codes.schema.json (urn:n2sf:common:verdict-codes:1)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 판정 코드 사전(DR-SCH-10, 정의서 부록 6) / backend/common/codes.py 의 dictionary() 출력. core GET /v1/codes 로도 읽는다.
 */
export interface VerdictCodes {
  dictionary_version: "1";
  codes: {
    code: string;
    stage: "반출" | "송신" | "전송" | "노드" | "반입" | "엔진 근거" | "실습" | "SDPN";
    action: "PASS" | "BLOCK" | "HOLD" | "RECORD";
    meaning: string;
    control_id: string;
    basis: string;
    in_appendix6: boolean;
  }[];
  retired: {
    code: string;
    replaced_by: string | null;
  }[];
  confirmed_controls: {
    control_id: "IF-2" | "IF-14" | "N2SF-ORG1-1" | "N2SF-ORG1-2";
    scope: string;
  }[];
}

export const VerdictCodesSchemaId = "urn:n2sf:common:verdict-codes:1" as const;
