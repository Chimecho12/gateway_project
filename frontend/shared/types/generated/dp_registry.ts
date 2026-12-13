/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/dp_registry.schema.json (urn:n2sf:audit:dp-registry:1)
 * 다시 만들기: cd frontend && npm run gen
 */

export type Hex64 = string;

/**
 * DeepProve 등록 항목(IF-DP-01, FR-DPR-03·06) / 모델(노드 증거 model_id + 가중치 해시)마다 한 항목. capacity 는 증명 용량(창 = 입력 토큰 + max_new_tokens 상한), prompt_rule 은 공용 모델 입력 규칙, tokenizer 는 게이트웨이가 다시 토큰화할 때 쓰는 것(none 이면 노드 ID 를 쓰고 팀 PC 가 맞댄다), trailing 은 대조 규칙(gemma: <end_of_turn> 뒤 증명 쪽 이어짐 허용). 키·증명 파일 경로는 두지 않는다.
 */
export interface DpRegistry {
  dp_reg_id: string;
  version: number;
  model_id: string;
  model_hash: Hex64;
  revision?: string | null;
  capacity: 64 | 128 | 256 | 512 | 1024 | 4096;
  prompt_rule: "gpt2" | "gemma3";
  prompt_limit?: number | null;
  tokenizer?: "none" | "hf" | "toy-gpt2" | "toy-gemma3";
  tokenizer_sha256?: Hex64 | null;
  /**
   * @maxItems 4
   */
  stop_ids?: [] | [number] | [number, number] | [number, number, number] | [number, number, number, number];
  trailing?: "none" | "gemma";
  status: "pending" | "active" | "retired";
  vk_sha256?: Hex64 | null;
  registered_at?: string | null;
  note?: string;
  baseline?: null | {
    baseline_id: string;
    dp_reg_id: string;
    dataset_version?: string;
    measured_at?: string;
    method?: string;
    n: number;
    k: number;
    /**
     * @minItems 2
     * @maxItems 2
     */
    ci95?: [number, number];
    u: number;
    window_n: number;
    m_star: number;
    sample_refs?: Hex64[];
  };
}

export const DpRegistrySchemaId = "urn:n2sf:audit:dp-registry:1" as const;
