/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/policy_bundle.schema.json (urn:n2sf:policy:bundle:5)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 정책 묶음(DR-SCH-08) / 원본은 config/policy/policy.json. provision 이 계산값(key_pins 의 config_sha256)을 채운 뒤 정책 서명 키(Ed25519, sig = {key_id, value})로 서명해 core 상태 디렉터리에 둔다. core 는 기동 때 서명을 검증하고 적재한다. 판 3: 서명 대상에 용도 필드 typ(n2sf-policy-bundle)를 넣는다(R1-L6). 판 4: 단조 증가 발행 번호 issue 를 서명 대상에 넣고, 운영 중에는 받은 번호보다 낮은 묶음을 받지 않는다(R2-M4, 판 2·3 은 받지 않음). 판 5: 목적지 xcert_dest_id(외부용 확인서 dest_id, 분석서 4.6.2 노드 공용 식별자, 모든 기관이 같은 값), transport.key_posting(키 설정이 공용 게시값과 다를 때 PC08 동작), experiments.api_key_in_capsule(PC04 시나리오 실험 판)을 더했다. 새로 서명하는 묶음은 판 5 이고 판 4 도 읽는다(없는 칸은 기본값).
 */
export interface PolicyBundle {
  typ: "n2sf-policy-bundle";
  /**
   * 서명 도구는 늘 5 로 쓴다. 4 는 읽기만(없는 칸은 기본값)
   */
  bundle_version: "4" | "5";
  /**
   * 단조 증가 발행 번호. provision 은 원본 값(1), lab.tools.policy 는 지금까지 쓴 가장 큰 번호 + 1 로 서명한다
   */
  issue: number;
  policy_version: string;
  scope_version: string;
  description?: string;
  transport: {
    mode: "ohttp_required" | "plain_allowed";
    relays: {
      relay_id: string;
      operator: string;
      role: string;
    }[];
    key_pins: {
      dest_id: string;
      key_id: number;
      config_sha256: string;
    }[];
    /**
     * FR-ENC-08: 켜면 egress 가 캡슐 안 BHTTP 요청 끝에 0 바이트를 덧붙여 길이를 bucket_bytes 의 배수로 맞춘다(RFC 9292 3.8절). 기본 끔
     */
    padding: {
      enabled: boolean;
      bucket_bytes: number;
    };
    unencapsulated_response: "discard";
    /**
     * FR-ENC-06·PC08: egress 가 쓰는 키 설정이 공용 게시값(등록 때 모든 기관에 나눈 값)과 다를 때 pathmon 동작. warn = 경고만, suspend = 경고 뒤 목적지 정지(닫는 방향). 없으면 warn
     */
    key_posting?: {
      on_mismatch: "warn" | "suspend";
    };
  };
  /**
   * @minItems 1
   */
  destinations: [
    {
      dest_id: string;
      /**
       * 외부용 확인서 dest_id(분석서 4.6.2: 노드 공용 식별자, 모든 기관이 같은 값, 예 node-01). 없으면 dest_id
       */
      xcert_dest_id?: string;
      operator: string;
      description?: string;
      grade_ceiling: "O" | "S" | "C";
      status: "active" | "suspended";
      route: "ohttp" | "internal";
      /**
       * @minItems 1
       */
      request_models: [string, ...string[]];
      approved_node_kids: string[];
      approved_models: {
        model_id: string;
        file_sha256: string;
        deepprove_commitment: string | null;
      }[];
    },
    ...{
      dest_id: string;
      /**
       * 외부용 확인서 dest_id(분석서 4.6.2: 노드 공용 식별자, 모든 기관이 같은 값, 예 node-01). 없으면 dest_id
       */
      xcert_dest_id?: string;
      operator: string;
      description?: string;
      grade_ceiling: "O" | "S" | "C";
      status: "active" | "suspended";
      route: "ohttp" | "internal";
      /**
       * @minItems 1
       */
      request_models: [string, ...string[]];
      approved_node_kids: string[];
      approved_models: {
        model_id: string;
        file_sha256: string;
        deepprove_commitment: string | null;
      }[];
    }[],
  ];
  auto_rules: {
    suspend_on: ("D-FNO" | "D-DRF" | "D-SWP" | "D-RPL" | "D-EVI")[];
  };
  experiments: {
    /**
     * true 일 때만 경로 ②(OHTTP 단독, 확인서·처리 증거 끔)를 허용한다
     */
    ohttp_only: boolean;
    /**
     * true 이고 요청자가 실험자 역할일 때만 경로 ③ 에서 현행 확인서(기관 키 서명·세션 연쇄, FR-CRT-09 의 O1 구성)를 노드에 보낸다. 기본은 외부용 확인서
     */
    current_certificate: boolean;
    /**
     * true 이면 egress 가 캡슐 안 BHTTP 헤더에 기관 API 키(authorization)를 넣으려 한다. 식별 위생 검사가 B-IDN 으로 막는 것을 보이는 PC04 시나리오·H 구성 대조용 실험 판. 없으면 false
     */
    api_key_in_capsule?: boolean;
  };
  sig?: {
    key_id: string;
    value: string;
  };
}

export const PolicyBundleSchemaId = "urn:n2sf:policy:bundle:5" as const;
