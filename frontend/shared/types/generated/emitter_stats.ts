/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/emitter_stats.schema.json (urn:n2sf:pathmon:emitter-stats:1.1)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 관제 API의 텔레메트리 발행기 상태 / GET /v1/pathmon/delivery의 emitters 항목. 판 1.1은 core의 봉인 저장소 쓰기 실패 여부를 추가한다.
 */
export interface EmitterStats {
  url_set: boolean;
  queued: number;
  dropped: number;
  dropped_by_reason: {
    queue_full: number;
    network: number;
    rejected: number;
    urgent_failed: number;
  };
  urgent_sent: number;
  invalid: number;
  pc02_pending?: number;
  store_write_failed?: boolean;
}

export const EmitterStatsSchemaId = "urn:n2sf:pathmon:emitter-stats:1.1" as const;
