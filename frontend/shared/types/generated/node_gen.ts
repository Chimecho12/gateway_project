/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/node_gen.schema.json (urn:n2sf:node:gen:1)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 노드 생성 메타데이터 n2sf_gen(IF-DP-09) / 노드 응답 최상위 n2sf_gen. 처리 증거 서명 전에 넣으므로 response_digest 가 덮는다. output_token_ids 는 엔진이 생성한 ID 그대로(멈춤 토큰이 나왔으면 그 토큰까지), finish_reason 은 멈춤 토큰이면 stop, max_new_tokens 는 엔진에 넘긴 고정값, model_input_sha256 은 모델이 본 입력 문자열(UTF-8)의 SHA-256, input_ids 는 그 입력의 토큰 ID. 단말 응답·노드 로그·관측 기록에는 나가지 않는다.
 */
export interface NodeGen {
  /**
   * @maxItems 1024
   */
  output_token_ids: number[];
  finish_reason: "stop" | "length";
  max_new_tokens: number;
  model_input_sha256: string;
  /**
   * @minItems 1
   * @maxItems 8192
   */
  input_ids: [number, ...number[]];
}

export const NodeGenSchemaId = "urn:n2sf:node:gen:1" as const;
