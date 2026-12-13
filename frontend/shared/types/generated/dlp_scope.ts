/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/dlp_scope.schema.json (urn:n2sf:dlp:scope:1)
 * 다시 만들기: cd frontend && npm run gen
 */

export type Item = "LABEL_CHECK" | "LAW_ID" | "SEC_MARK" | "REG_FP" | "AGY_WORD" | "PII" | "RISK" | "AGY_ID";

/**
 * 검사 범위표(DR-SCH-09, 정의서 부록 10) / config/dlp_scope/scope.yaml 을 읽은 결과. 8행(item) x 5열(target) = 40칸이 모두 한 번씩 있어야 한다.
 */
export interface DlpScope {
  scope_version: string;
  approved_by: string;
  targets: ["free_text", "slot", "attachment_rag", "history", "response"];
  /**
   * @minItems 8
   * @maxItems 8
   */
  items: [
    {
      item: Item;
      title: string;
      rules: string[];
    },
    {
      item: Item;
      title: string;
      rules: string[];
    },
    {
      item: Item;
      title: string;
      rules: string[];
    },
    {
      item: Item;
      title: string;
      rules: string[];
    },
    {
      item: Item;
      title: string;
      rules: string[];
    },
    {
      item: Item;
      title: string;
      rules: string[];
    },
    {
      item: Item;
      title: string;
      rules: string[];
    },
    {
      item: Item;
      title: string;
      rules: string[];
    },
  ];
  /**
   * @minItems 40
   * @maxItems 40
   */
  cells: [
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
    {
      item: Item;
      target: "free_text" | "slot" | "attachment_rag" | "history" | "response";
      status: "default" | "filled" | "fixed" | "na";
      apply: "decisive" | "advisory" | "block" | "off";
      threshold?: number | null;
      exceptions?: string[];
      basis: string;
    },
  ];
}

export const DlpScopeSchemaId = "urn:n2sf:dlp:scope:1" as const;
