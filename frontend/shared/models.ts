// 노드 모델 이름 표시. 모델 식별자(model_id)는 노드 /healthz 와 응답의 n2sf.model_id 에서 온 값 그대로이고,
// 여기서는 사람이 읽는 이름만 붙인다(backend/node/serving/engine.py PINS 의 display 와 같은 이름).

const LABELS: Record<string, string> = {
  gpt2: "GPT-2 124M",
  "gemma-3-270m-it": "Gemma 3 270M-it",
  distilgpt2: "DistilGPT-2 82M",
};

/** 응답한 모델의 표시 이름. 모르는 식별자는 그대로, 모의 모델(mock-llm-*, lab-ext-*)은 '모의 모델(식별자)'. */
export function modelLabel(id: string | null | undefined): string {
  if (!id) return "-";
  const label = LABELS[id];
  if (typeof label === "string") return label;
  if (/^(mock-llm|lab-ext)-/.test(id)) return `모의 모델(${id})`;
  return id;
}

/**
 * 정책 판 이름(policy_version)의 공개 모델 판 표지(-gpt2, -gemma3)로 그 판이 승인한 공개 모델을 적는다.
 * 실시간 관제의 요청 행에는 모델 식별자가 없으므로(원문 없이 단계·코드만) 요청 당시 정책 판으로 본 참고값이다.
 * 표지가 없으면 원래 승인 목록(모의 모델)이다.
 */
export function approvedModelsOf(policyVersion: string | null | undefined): string {
  if (!policyVersion) return "-";
  const parts = policyVersion.split("-");
  const names: string[] = [];
  if (parts.includes("gpt2")) names.push(modelLabel("gpt2"));
  if (parts.includes("gemma3")) names.push(modelLabel("gemma-3-270m-it"));
  return names.length > 1 ? `${names.join("·")}(바꾸는 중)` : names[0] ?? "모의 모델";
}
