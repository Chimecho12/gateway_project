/* 생성물: 손으로 고치지 않는다.
 * 원본: backend/common/schemas/policy_bundle.schema.json (urn:n2sf:policy:bundle:6)
 * 다시 만들기: cd frontend && npm run gen
 */

/**
 * 정책 묶음(DR-SCH-08) / 원본은 config/policy/policy.json. provision 이 계산값(key_pins 의 config_sha256)을 채운 뒤 정책 서명 키(Ed25519, sig = {key_id, value})로 서명해 core 상태 디렉터리에 둔다. core 는 기동 때 서명을 검증하고 적재한다. 판 3: 서명 대상에 용도 필드 typ(n2sf-policy-bundle)를 넣는다(R1-L6). 판 4: 단조 증가 발행 번호 issue 를 서명 대상에 넣고, 운영 중에는 받은 번호보다 낮은 묶음을 받지 않는다(R2-M4, 판 2·3 은 받지 않음). 판 5: 목적지 xcert_dest_id(외부용 확인서 dest_id, 분석서 4.6.2 노드 공용 식별자, 모든 기관이 같은 값), transport.key_posting(키 설정이 공용 게시값과 다를 때 PC08 동작), experiments.api_key_in_capsule(PC04 시나리오 실험 판)을 더했다. 판 6(D3): 승인 노드·모델마다 근거(provenance: 출처·등록자·승인자·승인 초안, GOV-REF-01), 검사 범위표 내용 해시(scope_sha256), 2인 승인 근거(approval: control 의 승인 전용 열쇠 POL-APPROVE-01 로 서명한 승인서, 작성자 ≠ 승인자, INV-POL-01)를 더했다. 서명은 관리 PC 도구가 승인된 초안만 받아 한다(결정 4). 새로 서명하는 묶음은 판 6 이고 판 4·5 도 읽는다(없는 칸은 기본값). 승인서가 없는 판 6 묶음은 기준 판(provision 과 VM 묶음 첫 판)뿐이다.
 */
export interface PolicyBundle {
  typ: "n2sf-policy-bundle";
  /**
   * 서명 도구는 늘 6 으로 쓴다. 4·5 는 읽기만(없는 칸은 기본값)
   */
  bundle_version: "4" | "5" | "6";
  /**
   * 단조 증가 발행 번호. provision 은 원본 값(1), lab.tools.policy 는 지금까지 쓴 가장 큰 번호 + 1 로 서명한다
   */
  issue: number;
  policy_version: string;
  scope_version: string;
  /**
   * 판 6: 검사 범위표(config/dlp_scope/scope.yaml)를 읽은 값의 JCS SHA-256(backend.dlp.scope.scope_digest). 원본은 provision 자리표시자이고 provision·관리 PC 도구가 채운다. control 의 범위표 현황이 실제 범위표와 대조한다(GOV-POL-01·02)
   */
  scope_sha256?: string;
  /**
   * 판 6: 2인 승인 근거. 형식은 policy_approval 스키마(승인서 안에 control 의 서명이 따로 있다). draft_hash 는 이 묶음에서 issue·approval·sig 를 뺀 객체의 JCS SHA-256 과 같아야 한다. 없으면 기준 판
   */
  approval?: {
    [k: string]: unknown | undefined;
  };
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
      /**
       * 판 6: 승인 노드 키(approved_node_kids)마다 근거. 키 집합이 approved_node_kids 와 같아야 한다
       */
      node_provenance?: {
        [k: string]: Provenance | undefined;
      };
      approved_models: {
        model_id: string;
        file_sha256: string;
        deepprove_commitment: string | null;
        provenance?: Provenance;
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
      /**
       * 판 6: 승인 노드 키(approved_node_kids)마다 근거. 키 집합이 approved_node_kids 와 같아야 한다
       */
      node_provenance?: {
        [k: string]: Provenance | undefined;
      };
      approved_models: {
        model_id: string;
        file_sha256: string;
        deepprove_commitment: string | null;
        provenance?: Provenance;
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
/**
 * 승인 목록 근거(GOV-REF-01). 등록자·승인자는 관리자 HMAC 참조값(16진수 16자) 또는 provision(기준 판). 초안에서는 비울 수 있고(null) control 이 작성자·승인자로 채운다. 서명된 판 6 묶음에는 비운 칸이 없어야 한다
 */
export interface Provenance {
  /**
   * 출처(예: huggingface:openai-community/gpt2@리비전, provision:노드 증거 키)
   */
  source: string;
  registered_by: string | null;
  approved_by: string | null;
  /**
   * 승인한 초안 번호(control) 또는 provision
   */
  approved_in: string | null;
}

export const PolicyBundleSchemaId = "urn:n2sf:policy:bundle:6" as const;
