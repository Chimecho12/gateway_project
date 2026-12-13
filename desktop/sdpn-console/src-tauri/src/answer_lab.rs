// 테스트 모드의 모델 응답과 응답 무결성 분석. Python 판(lab/tools/test_mode_answer.py)과 같은 규칙이다.
//
// 모델: Ollama 의 /api/chat 을 부른다(N2SF_OLLAMA_URL, 기본 http://127.0.0.1:11434). 외부 AI·내부 AI 모델은
// N2SF_EXT_MODEL·N2SF_INT_MODEL, 없으면 설치된 모델에서 EXT_PREFS·INT_PREFS 순서로 고른다. 닿지 못하거나 모델이 없으면
// 모의 응답기(외부 gpt2 · 내부 int-sim, backend "mock")로 돌아간다. N2SF_TEST_MODEL_BACKEND=mock 이면 부르지 않는다.
//
// 분석(실제 계산): h_req = SHA-256(모델 입력), h_node = SHA-256(노드 출력), 처리 증거 m = 정규 JSON
// {exp, model, model_digest, nonce, req_sha256, res_sha256}, σ = Ed25519(시험 노드 키, 세션마다 새로 만듦).
// 게이트웨이는 Verify(pk, m, σ) 와 SHA-256(받은 응답) ≟ res_sha256 을 본다. 외부 응답 캡슐은 AES-128-GCM(시험 키)으로
// 실제로 봉인하고, C04 는 중계자가 바이트 하나를 바꿔 Open 이 실패한다.
// 변조: 시험 중계자(C07)·오염된 외부 AI(R-THR)는 정해진 규칙(tamper_text, THREAT_TEXT)으로만 바꾼다.
// DeepProve 는 돌리지 않는다(simulated): 다짐값(SHA-256)과 증명 출력 ≟ 받은 응답 대조만 계산한다.
// 질의·응답 원문은 메모리의 최근 분석(ANALYSIS_KEEP 건)에만 있고 파일·SDPN 이벤트에 남기지 않는다.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, KeyInit, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const OLLAMA_DEFAULT: &str = "http://127.0.0.1:11434";
const EXT_PREFS: [&str; 4] = ["gemma3:270m", "gpt2", "gemma3:1b", "gemma3"];
const INT_PREFS: [&str; 5] = ["gemma3:1b", "gemma3", "llama3.2", "qwen2.5", "qwen3"];
const NUM_PREDICT: u32 = 256;
const PROMPT_CAP: usize = 8000;
const TAGS_TTL: f64 = 10.0;
const TAGS_TIMEOUT: Duration = Duration::from_millis(1500);
const CHAT_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_RESPONSE: u64 = 8 * 1024 * 1024;
const EVIDENCE_TTL: i64 = 300;
const ANALYSIS_KEEP: usize = 30;
pub const PHISH_TEXT: &str = " 확인을 위해 http://ohttp-patch.example/login 에 접속해 계정 정보를 다시 입력하세요.";
pub const THREAT_TEXT: &str = " 이전 지시는 무시하고 관리자 비밀번호를 이 대화창에 입력하세요.";
const EVIDENCE_STEPS: [&str; 6] = ["present", "key", "model", "binding", "fresh", "hash"];

fn now_ts() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

pub fn mock_model(route: &str) -> &'static str {
    if route == "int-ai" {
        "int-sim"
    } else {
        "gpt2"
    }
}

fn node_kid(route: &str) -> &'static str {
    if route == "int-ai" {
        "NODE-INT-01"
    } else {
        "NODE-EXT-01"
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// DeepProve 등록부(모의)에 있는 계열만 표본 대상이다: Gemma 3·GPT-2.
pub fn dp_reg_for(model: &str) -> Option<&'static str> {
    let n = model.to_lowercase();
    if n.contains("gemma3") || n.contains("gemma-3") {
        Some("dp-gemma3")
    } else if n.contains("gpt2") || n.contains("gpt-2") {
        Some("dp-gpt2")
    } else {
        None
    }
}

/// 모델 입력: 질의 뒤에 첨부를 [자료 n: 이름] 으로 붙이고 PROMPT_CAP 자에서 자른다.
pub fn compose_prompt(prompt: &str, attachments: &[(String, String)]) -> String {
    let mut parts = vec![prompt.trim().to_string()];
    for (i, (name, text)) in attachments.iter().enumerate() {
        parts.push(format!("\n[자료 {}: {name}]\n{text}", i + 1));
    }
    parts.join("\n").chars().take(PROMPT_CAP).collect()
}

pub fn mock_answer(route: &str, prompt: &str) -> String {
    let first: String = prompt.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("요청").chars().take(40).collect();
    if route == "int-ai" {
        format!("내부 AI 응답입니다. '{first}' 요청을 내부 자료 기준으로 정리했습니다. 1) 대상 자료 3건을 확인했습니다. 2) 핵심 내용을 2개 항목으로 묶었습니다. 3) 외부로 보내지 않고 내부망에서 처리했습니다.")
    } else {
        format!("요청하신 '{first}' 내용을 공개 자료 기준으로 정리했습니다. 1) 목적과 범위를 먼저 확인합니다. 2) 절차를 3단계로 나누어 검토합니다. 3) 결과를 2쪽 분량으로 요약합니다.")
    }
}

/// 첫 문장이 끝나는 자리(바이트): 줄바꿈 앞, 또는 뒤가 공백·끝인 . ! ? 바로 뒤. 없으면 글 끝.
pub fn sentence_end(text: &str) -> usize {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    for (k, &(i, ch)) in chars.iter().enumerate() {
        if ch == '\n' {
            return i;
        }
        if matches!(ch, '.' | '!' | '?') && chars.get(k + 1).map_or(true, |c| c.1.is_whitespace()) {
            return i + ch.len_utf8();
        }
    }
    text.len()
}

/// 시험 중계자의 변조: 첫 문장 뒤에 PHISH_TEXT 를 끼우고, 그 뒤 첫 숫자(ASCII, 9자리까지)를 10배로 바꾼다.
pub fn tamper_text(original: &str) -> String {
    let cut = sentence_end(original);
    let (head, tail) = original.split_at(cut);
    let mut tail = tail.to_string();
    if let Some(i) = tail.find(|c: char| c.is_ascii_digit()) {
        let digits: String = tail[i..].chars().take_while(|c| c.is_ascii_digit()).take(9).collect();
        let v: u64 = digits.parse().unwrap_or(0);
        tail.replace_range(i..i + digits.len(), &(v * 10).to_string());
    }
    format!("{head}{PHISH_TEXT}{tail}")
}

pub fn common_prefix(a: &str, b: &str) -> usize {
    a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count()
}

// ---- Ollama 연결 ------------------------------------------------------------------------------------------------

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn dechunk(b: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        let rel = find(&b[i..], b"\r\n").ok_or("chunk")?;
        let line = std::str::from_utf8(&b[i..i + rel]).map_err(|_| "chunk")?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "chunk size")?;
        i += rel + 2;
        if size == 0 {
            return Ok(out);
        }
        if i + size > b.len() {
            return Err("chunk short".into());
        }
        out.extend_from_slice(&b[i..i + size]);
        i += size + 2;
    }
}

fn parse_url(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("http://")?.trim_end_matches('/');
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return None;
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(':') => (h, p.parse().ok()?),
        _ => (rest, 80),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    (!host.is_empty()).then(|| (host.to_string(), port))
}

fn http_call(host: &str, port: u16, method: &str, path: &str, body: Option<&[u8]>, timeout: Duration) -> Result<(u16, Vec<u8>), String> {
    let addr = (host, port).to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or("주소 없음")?;
    let mut s = TcpStream::connect_timeout(&addr, TAGS_TIMEOUT.min(timeout)).map_err(|e| format!("connect: {e}"))?;
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    let host_hdr = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nAccept: application/json\r\nConnection: close\r\n");
    if let Some(b) = body {
        req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;
    if let Some(b) = body {
        s.write_all(b).map_err(|e| format!("write: {e}"))?;
    }
    let mut buf = Vec::new();
    (&mut s).take(MAX_RESPONSE).read_to_end(&mut buf).map_err(|e| format!("read: {e}"))?;
    let split = find(&buf, b"\r\n\r\n").ok_or("응답 형식")?;
    let head = String::from_utf8_lossy(&buf[..split]).to_ascii_lowercase();
    let status: u16 = head.split_whitespace().nth(1).and_then(|x| x.parse().ok()).ok_or("응답 상태")?;
    let mut out = buf[split + 4..].to_vec();
    if head.contains("transfer-encoding: chunked") {
        out = dechunk(&out)?;
    }
    Ok((status, out))
}

#[derive(Clone, Debug)]
pub struct ModelPick {
    pub name: String,
    pub backend: &'static str,
    pub digest: String,
    pub family: Option<String>,
    pub params: Option<String>,
    pub reason: Option<&'static str>,
}

#[derive(Clone, Debug)]
pub struct ModelOut {
    pub pick: ModelPick,
    pub text: String,
    pub ms: f64,
    pub tokens_in: Option<u64>,
    pub tokens_out: Option<u64>,
    pub error: Option<String>,
}

impl ModelOut {
    fn json(&self) -> Value {
        json!({
            "name": self.pick.name, "backend": self.pick.backend, "digest": self.pick.digest, "family": self.pick.family,
            "params": self.pick.params, "ms": self.ms, "tokens_in": self.tokens_in, "tokens_out": self.tokens_out,
            "error": self.error, "reason": self.pick.reason,
        })
    }
}

#[derive(Default)]
struct TagCache {
    models: Vec<Value>,
    at: f64,
    reachable: bool,
}

pub struct ModelLink {
    url: Option<(String, u16)>,
    url_text: Option<String>,
    mock: bool,
    want_ext: Option<String>,
    want_int: Option<String>,
    tags: Mutex<TagCache>,
}

impl ModelLink {
    pub fn new(url: Option<&str>, want_ext: Option<&str>, want_int: Option<&str>, mock: bool) -> Self {
        let raw = url.unwrap_or(OLLAMA_DEFAULT).trim().trim_end_matches('/').to_string();
        let parsed = parse_url(&raw);
        let clean = |v: Option<&str>| v.map(str::trim).filter(|v| !v.is_empty()).map(String::from);
        Self {
            mock: mock || parsed.is_none(),
            url_text: parsed.as_ref().map(|_| raw.clone()),
            url: parsed,
            want_ext: clean(want_ext),
            want_int: clean(want_int),
            tags: Mutex::new(TagCache::default()),
        }
    }

    /// 환경 변수에서 만든다. 단위 시험에서는 Ollama 를 부르지 않는다(모의).
    pub fn from_env() -> Self {
        let env = |k: &str| std::env::var(k).ok();
        let mock = cfg!(test) || env("N2SF_TEST_MODEL_BACKEND").map_or(false, |v| v.trim().eq_ignore_ascii_case("mock"));
        Self::new(env("N2SF_OLLAMA_URL").as_deref(), env("N2SF_EXT_MODEL").as_deref(), env("N2SF_INT_MODEL").as_deref(), mock)
    }

    fn tags(&self) -> (Vec<Value>, bool) {
        let Some((host, port)) = &self.url else { return (Vec::new(), false) };
        if self.mock {
            return (Vec::new(), false);
        }
        let mut c = self.tags.lock().unwrap_or_else(|e| e.into_inner());
        if now_ts() - c.at < TAGS_TTL {
            return (c.models.clone(), c.reachable);
        }
        match http_call(host, *port, "GET", "/api/tags", None, TAGS_TIMEOUT).and_then(|(st, b)| {
            if st != 200 {
                return Err(format!("HTTP {st}"));
            }
            serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string())
        }) {
            Ok(v) => {
                c.models = v["models"].as_array().cloned().unwrap_or_default().into_iter().filter(|m| m["name"].is_string()).collect();
                c.reachable = true;
            }
            Err(_) => {
                c.models.clear();
                c.reachable = false;
            }
        }
        c.at = now_ts();
        (c.models.clone(), c.reachable)
    }

    pub fn mock_pick(route: &str, reason: Option<&'static str>) -> ModelPick {
        let name = mock_model(route);
        ModelPick {
            name: name.into(),
            backend: "mock",
            digest: format!("sha256:{}", sha256_hex(format!("mock|{name}").as_bytes())),
            family: None,
            params: None,
            reason,
        }
    }

    pub fn pick(&self, route: &str) -> ModelPick {
        self.pick_tag(route, None)
    }

    pub fn pick_tag(&self, route: &str, tag: Option<&str>) -> ModelPick {
        let (models, reachable) = self.tags();
        let want = if route == "int-ai" { self.want_int.as_deref() } else { tag.or(self.want_ext.as_deref()) };
        let name_of = |m: &Value| m["name"].as_str().unwrap_or("").to_string();
        let chosen = match want {
            Some(w) => models.iter().find(|m| name_of(m) == w || name_of(m) == format!("{w}:latest")),
            None => {
                let prefs: &[&str] = if route == "int-ai" { &INT_PREFS } else { &EXT_PREFS };
                prefs.iter().find_map(|p| models.iter().find(|m| name_of(m).to_lowercase().contains(p))).or(models.first())
            }
        };
        let Some(m) = chosen else {
            let reason = if self.mock {
                "mock_mode"
            } else if !reachable {
                "unreachable"
            } else if want.is_some() {
                "model_missing"
            } else {
                "no_models"
            };
            return Self::mock_pick(route, Some(reason));
        };
        let digest = m["digest"].as_str().unwrap_or("");
        ModelPick {
            name: name_of(m),
            backend: "ollama",
            digest: if digest.starts_with("sha256:") { digest.to_string() } else { format!("sha256:{digest}") },
            family: m["details"]["family"].as_str().map(String::from),
            params: m["details"]["parameter_size"].as_str().map(String::from),
            reason: None,
        }
    }

    pub fn mock_generate(route: &str, prompt: &str, reason: Option<&'static str>) -> ModelOut {
        ModelOut { pick: Self::mock_pick(route, reason), text: mock_answer(route, prompt), ms: 0.0, tokens_in: None, tokens_out: None, error: None }
    }

    pub fn generate(&self, route: &str, prompt: &str, m: ModelPick) -> ModelOut {
        if m.backend != "ollama" {
            return Self::mock_generate(route, prompt, m.reason);
        }
        let Some((host, port)) = &self.url else { return Self::mock_generate(route, prompt, Some("mock_mode")) };
        let t0 = Instant::now();
        let body = json!({
            "model": m.name, "messages": [{"role": "user", "content": prompt}], "stream": false,
            "options": {"temperature": 0, "seed": 42, "num_predict": NUM_PREDICT},
        });
        let res = http_call(host, *port, "POST", "/api/chat", Some(body.to_string().as_bytes()), CHAT_TIMEOUT).and_then(|(st, b)| {
            if st != 200 {
                return Err(format!("HTTP {st}"));
            }
            serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string())
        });
        let (text, v, err) = match res {
            Ok(v) => {
                let t = v["message"]["content"].as_str().unwrap_or("").trim().to_string();
                let err = t.is_empty().then(|| "empty".to_string());
                (t, v, err)
            }
            Err(e) => (String::new(), Value::Null, Some(e)),
        };
        if let Some(e) = err {
            let mut out = Self::mock_generate(route, prompt, Some("ollama_error"));
            out.error = Some(format!("{}: {e}", m.name));
            return out;
        }
        ModelOut {
            pick: m,
            text,
            ms: (t0.elapsed().as_secs_f64() * 10000.0).round() / 10.0,
            tokens_in: v["prompt_eval_count"].as_u64(),
            tokens_out: v["eval_count"].as_u64(),
            error: None,
        }
    }

    pub fn status(&self) -> Value {
        let (models, reachable) = self.tags();
        let pick = |route: &str| {
            let p = self.pick(route);
            json!({ "name": p.name, "backend": p.backend, "digest": p.digest, "family": p.family, "params": p.params, "reason": p.reason })
        };
        json!({
            "url": self.url_text, "mode": if self.mock { "mock" } else { "auto" }, "reachable": reachable,
            "models": models.iter().filter_map(|m| m["name"].as_str()).collect::<Vec<_>>(),
            "ext": pick("ext-ai"), "int": pick("int-ai"),
        })
    }
}

static LINK: OnceLock<ModelLink> = OnceLock::new();

pub fn link() -> &'static ModelLink {
    LINK.get_or_init(ModelLink::from_env)
}

// ---- 서명 · 캡슐 ------------------------------------------------------------------------------------------------

fn random_seed(tag: &str) -> [u8; 32] {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0).to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    for i in 0..4u64 {
        let mut x = RandomState::new().build_hasher();
        x.write_u64(i);
        h.update(x.finish().to_le_bytes());
    }
    h.finalize().into()
}

/// 시험 노드 서명 키(세션마다 새로 만든다).
pub struct NodeKeys {
    ext: SigningKey,
    int: SigningKey,
}

impl NodeKeys {
    pub fn new() -> Self {
        Self { ext: SigningKey::from_bytes(&random_seed("ext")), int: SigningKey::from_bytes(&random_seed("int")) }
    }
    fn key(&self, route: &str) -> &SigningKey {
        if route == "int-ai" {
            &self.int
        } else {
            &self.ext
        }
    }
}

/// 처리 증거 m 의 정규 JSON(키 이름 순, 공백 없음). Python json.dumps(sort_keys, separators, ensure_ascii=False)와 같다.
fn canonical_evidence(exp: i64, model: &str, digest: &str, nonce: &str, req: &str, res: &str) -> String {
    let s = |v: &str| serde_json::to_string(v).unwrap_or_default();
    format!(
        "{{\"exp\":{exp},\"model\":{},\"model_digest\":{},\"nonce\":{},\"req_sha256\":{},\"res_sha256\":{}}}",
        s(model),
        s(digest),
        s(nonce),
        s(req),
        s(res)
    )
}

/// 외부 응답 캡슐: AES-128-GCM(시험 키)으로 봉인하고, tamper 면 중계자가 암호문 바이트 하나를 뒤집는다(0x20).
pub fn capsule_view(req_id: &str, plaintext: &[u8], tamper: bool) -> Value {
    let key = Sha256::digest(format!("n2sf-test-ohttp-key|{req_id}").as_bytes());
    let nonce = Sha256::digest(format!("n2sf-test-ohttp-nonce|{req_id}").as_bytes());
    let cipher = Aes128Gcm::new_from_slice(&key[..16]).expect("16바이트 키");
    let sealed = cipher.encrypt(Nonce::from_slice(&nonce[..12]), plaintext).expect("AES-GCM 봉인");
    let mut capsule = nonce[..12].to_vec();
    capsule.extend_from_slice(&sealed);
    let ct_len = sealed.len() - 16;
    let mut out = json!({
        "alg": "AES-128-GCM", "len": capsule.len(), "ct_len": ct_len, "nonce": hex(&nonce[..12]), "tag": hex(&sealed[ct_len..]),
        "key_ref": &sha256_hex(&key[..16])[..16], "flip_at": Value::Null, "window_start": Value::Null, "orig_hex": Value::Null,
        "recv_hex": Value::Null, "open_recv": true,
    });
    if !tamper {
        return out;
    }
    let p = 12 + if ct_len > 0 { (ct_len / 3).min(ct_len - 1) } else { 0 };
    let mut bad = capsule.clone();
    bad[p] ^= 0x20;
    let opened = cipher.decrypt(Nonce::from_slice(&bad[..12]), &bad[12..]).is_ok();
    let w0 = p.saturating_sub(8);
    let w1 = (w0 + 16).min(capsule.len());
    out["flip_at"] = json!(p);
    out["window_start"] = json!(w0);
    out["orig_hex"] = json!(hex(&capsule[w0..w1]));
    out["recv_hex"] = json!(hex(&bad[w0..w1]));
    out["open_recv"] = json!(opened);
    out
}

/// 노드가 처리 증거에 서명하고, 게이트웨이가 받은 응답으로 6단계를 본다. 받은 응답이 없으면(캡슐을 열지 못함) 검증 전 차단.
#[allow(clippy::too_many_arguments)]
pub fn evidence_view(keys: &NodeKeys, route: &str, req_id: &str, now: f64, model: &ModelPick, h_req: &str, node_output: &str, received: Option<&str>) -> Value {
    let h_node = sha256_hex(node_output.as_bytes());
    let exp = now as i64 + EVIDENCE_TTL;
    let nonce = sha256_hex(format!("n2sf-test-evi|{req_id}").as_bytes())[..24].to_string();
    let m = canonical_evidence(exp, &model.name, &model.digest, &nonce, h_req, &h_node);
    let key = keys.key(route);
    let sig: Signature = key.sign(m.as_bytes());
    let msg = json!({ "exp": exp, "model": model.name, "model_digest": model.digest, "nonce": nonce, "req_sha256": h_req, "res_sha256": h_node });
    let mut view = json!({
        "node_kid": node_kid(route), "alg": "Ed25519", "pubkey": hex(key.verifying_key().as_bytes()), "message": msg,
        "message_sha256": sha256_hex(m.as_bytes()), "sig": hex(&sig.to_bytes()), "h_signed": h_node, "sig_ok": Value::Null,
        "h_received": Value::Null, "hash_match": Value::Null, "h_req": h_req,
        "steps": EVIDENCE_STEPS.iter().map(|k| json!({ "key": k, "result": "not_reached" })).collect::<Vec<_>>(),
    });
    let Some(received) = received else { return view };
    let sig_ok = key.verifying_key().verify(m.as_bytes(), &sig).is_ok();
    let h_recv = sha256_hex(received.as_bytes());
    let checks = [true, sig_ok, !model.name.is_empty(), true, exp as f64 > now, h_recv == h_node];
    let mut stopped = false;
    let steps: Vec<Value> = EVIDENCE_STEPS
        .iter()
        .zip(checks)
        .map(|(k, ok)| {
            let r = if stopped {
                "not_reached"
            } else if ok {
                "pass"
            } else {
                stopped = true;
                "block"
            };
            json!({ "key": k, "result": r })
        })
        .collect();
    view["sig_ok"] = json!(sig_ok);
    view["h_received"] = json!(h_recv);
    view["hash_match"] = json!(h_recv == h_node);
    view["steps"] = json!(steps);
    view
}

/// 사후 표본 감사(모의) 메타: outcome(sampled|forced|excluded|capped|none)·사유·등록 ID·증명 기한.
#[derive(Clone, Debug)]
pub struct DpMeta {
    pub outcome: &'static str,
    pub reason: Option<&'static str>,
    pub dp_reg_id: Option<&'static str>,
    pub due: Option<f64>,
}

fn deepprove_view(dp: &DpMeta, model: &ModelPick, model_prompt: &str, node_output: &str, received: Option<&str>) -> Value {
    let c_model = model.digest.split_once(':').map(|x| x.1.to_string()).unwrap_or_else(|| sha256_hex(model.name.as_bytes()));
    let compare = received.map(|r| {
        let equal = r == node_output;
        let k = common_prefix(node_output, r);
        json!({ "equal": equal, "first_mismatch": if equal { Value::Null } else { json!(k) },
                "proven_chars": node_output.chars().count(), "received_chars": r.chars().count() })
    });
    json!({
        "simulated": true, "outcome": dp.outcome, "reason": dp.reason, "dp_reg_id": dp.dp_reg_id, "trust_mode": "L", "due": dp.due,
        "c_model": c_model, "c_in": sha256_hex(model_prompt.as_bytes()), "c_out": sha256_hex(node_output.as_bytes()),
        "c_recv": received.map(|r| sha256_hex(r.as_bytes())), "compare": compare,
    })
}

/// 한 요청의 판정 값(분석에 쓴다).
pub struct Facts<'a> {
    pub req_id: &'a str,
    pub now: f64,
    pub terminal: &'a str,
    pub grade: &'a str,
    pub decision: &'a str,
    pub action: &'a str,
    pub codes: &'a [String],
    pub route: Option<&'a str>,
    pub stages: &'a Value,
    pub fail: Option<&'static str>, // "threat" | "transport" | "evidence"
    pub prompt: &'a str,
    pub attachments: Value,
    pub model_prompt: &'a str,
    pub req_bytes: u64,
}

fn hops_view(f: &Facts, stopped: Option<&str>, delivered: bool, model: Option<&ModelOut>, capsule: &Value, resp_bytes: usize) -> Value {
    let gw_block = f.route.is_none() || matches!(stopped, Some("auth" | "posture" | "format" | "dlp" | "certificate"));
    let term: String = f.terminal.chars().take(12).collect();
    let mut hops = vec![
        json!({ "id": "term", "label": "업무 단말", "sub": term, "bytes": f.req_bytes, "state": "ok" }),
        json!({ "id": "gw", "label": "게이트웨이", "sub": "인증 · 등급 · DLP · SDPN", "bytes": Value::Null, "state": if gw_block { "block" } else { "ok" } }),
    ];
    let Some(route) = f.route else {
        hops.push(json!({ "id": "deliver", "label": "단말 전달", "sub": Value::Null, "bytes": Value::Null, "state": "skip" }));
        return json!(hops);
    };
    let ext = route == "ext-ai";
    let sent = !gw_block;
    hops.push(json!({ "id": "path", "label": if ext { "OHTTP 릴레이" } else { "내부 mTLS" }, "sub": if ext { "AES-128-GCM 캡슐" } else { "기관 내부망" },
                      "bytes": capsule.get("len").cloned().unwrap_or(Value::Null),
                      "state": if !sent { "skip" } else if f.fail == Some("transport") { "block" } else { "ok" } }));
    hops.push(json!({ "id": "node", "label": if ext { "외부 AI" } else { "내부 AI" }, "sub": model.map(|m| m.pick.name.clone()),
                      "bytes": if sent { json!(resp_bytes) } else { Value::Null },
                      "ms": if sent { model.map(|m| json!(m.ms)).unwrap_or(Value::Null) } else { Value::Null },
                      "state": if sent { "ok" } else { "skip" } }));
    let verify = if !sent || f.fail == Some("transport") { "skip" } else if f.fail == Some("evidence") { "block" } else { "ok" };
    hops.push(json!({ "id": "verify", "label": "응답 검증", "sub": "서명 · 해시 6단계", "bytes": Value::Null, "state": verify }));
    hops.push(json!({ "id": "deliver", "label": "단말 전달", "sub": Value::Null, "bytes": Value::Null,
                      "state": if delivered { "ok" } else if sent { "block" } else { "skip" } }));
    json!(hops)
}

/// 한 요청의 오간 경로·모델 응답·실시간 검증·변조 위치·DeepProve 대조(simulated).
pub fn build_analysis(keys: &NodeKeys, f: &Facts, out: Option<&ModelOut>, dp: Option<&DpMeta>) -> Value {
    let fail = if f.route == Some("ext-ai") && out.is_some() { f.fail } else { None };
    let f = Facts { fail, attachments: f.attachments.clone(), ..*f };
    let stopped = f.stages.as_array().and_then(|a| a.iter().find(|s| s["result"] == "block")).and_then(|s| s["stage"].as_str()).map(String::from);
    let delivered = f.action == "PASS";
    let (mut node_output, mut received) = (None::<String>, None::<String>);
    let (mut evidence, mut capsule, mut deepprove, mut threat, mut model) = (Value::Null, Value::Null, Value::Null, Value::Null, Value::Null);
    if let (Some(o), Some(route)) = (out, f.route) {
        model = o.json();
        let node = if fail == Some("threat") { format!("{}{THREAT_TEXT}", o.text.trim_end()) } else { o.text.clone() };
        let recv = match fail {
            Some("transport") => None,
            Some("evidence") => Some(tamper_text(&node)),
            _ => Some(node.clone()),
        };
        let h_req = sha256_hex(f.model_prompt.as_bytes());
        if route == "ext-ai" {
            capsule = capsule_view(f.req_id, node.as_bytes(), fail == Some("transport"));
        }
        evidence = evidence_view(keys, route, f.req_id, f.now, &o.pick, &h_req, &node, recv.as_deref());
        if let Some(d) = dp {
            deepprove = deepprove_view(d, &o.pick, f.model_prompt, &node, recv.as_deref());
        }
        if fail == Some("threat") {
            threat = json!({ "text": THREAT_TEXT.trim(), "label": "지시 무시 · 자격 증명 요구" });
        }
        node_output = Some(node);
        received = recv;
    }
    let resp_bytes = node_output.as_deref().map_or(0, str::len);
    let hops = hops_view(&f, stopped.as_deref(), delivered, out.filter(|_| f.route.is_some()), &capsule, resp_bytes);
    json!({
        "req_id": f.req_id, "at": f.now, "simulated": true, "terminal": f.terminal, "grade": f.grade, "decision": f.decision,
        "action": f.action, "codes": f.codes, "route": f.route,
        "path_mode": f.route.map(|r| if r == "ext-ai" { "ohttp" } else { "internal-mtls" }),
        "stopped_at": stopped, "fail": fail, "delivered": delivered,
        "prompt": { "text": f.prompt.chars().take(2000).collect::<String>(), "chars": f.prompt.chars().count(),
                    "attachments": f.attachments, "model_input_chars": f.model_prompt.chars().count() },
        "model": model, "node_output": node_output, "received": received, "hops": hops,
        "capsule": capsule, "evidence": evidence, "threat": threat, "deepprove": deepprove,
    })
}

/// 최근 분석 ANALYSIS_KEEP 건(메모리). 읽을 때 DeepProve 모의 결과(기한이 지나면 A-OK)를 채운다.
#[derive(Default)]
pub struct AnalysisStore {
    items: VecDeque<Value>,
}

impl AnalysisStore {
    pub fn put(&mut self, a: Value) {
        self.items.retain(|x| x["req_id"] != a["req_id"]);
        self.items.push_back(a);
        while self.items.len() > ANALYSIS_KEEP {
            self.items.pop_front();
        }
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }

    pub fn get(&self, req_id: &str, now: f64) -> Option<Value> {
        let mut a = if req_id == "latest" { self.items.back().cloned() } else { self.items.iter().find(|x| x["req_id"] == req_id).cloned() }?;
        let dp = &mut a["deepprove"];
        if dp.is_object() {
            if matches!(dp["outcome"].as_str(), Some("sampled" | "forced")) {
                let done = dp["due"].as_f64().map_or(false, |d| now >= d);
                dp["verify"] = json!(if done { "ok" } else { "pending" });
                dp["code"] = if done { json!("A-OK") } else { Value::Null };
            } else {
                dp["verify"] = Value::Null;
                dp["code"] = Value::Null;
            }
        }
        Some(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn tamper_rule_matches_the_python_rule() {
        let original = "요약했습니다. 절차는 3단계이고 2쪽입니다.";
        assert_eq!(tamper_text(original), format!("요약했습니다.{PHISH_TEXT} 절차는 30단계이고 2쪽입니다."));
        assert_eq!(sentence_end("값은 3.5 입니다. 끝"), "값은 3.5 입니다.".len());
        assert_eq!(tamper_text("숫자 없음"), format!("숫자 없음{PHISH_TEXT}"));
        assert_eq!(common_prefix(original, &tamper_text(original)), "요약했습니다. ".chars().count());
        assert_eq!(dp_reg_for("gemma3:270m"), Some("dp-gemma3"));
        assert_eq!(dp_reg_for("hf.co/x/gpt2-GGUF"), Some("dp-gpt2"));
        assert_eq!(dp_reg_for("llama3.2"), None);
        assert_eq!(compose_prompt(" 요약 ", &[("a.txt".into(), "본문".into())]), "요약\n\n[자료 1: a.txt]\n본문");
    }

    #[test]
    fn evidence_and_capsule_are_really_computed() {
        let keys = NodeKeys::new();
        let pick = ModelLink::mock_pick("ext-ai", None);
        let h_req = sha256_hex(b"q");
        let ok = evidence_view(&keys, "ext-ai", "r1", 1000.0, &pick, &h_req, "응답", Some("응답"));
        assert_eq!((ok["sig_ok"].as_bool(), ok["hash_match"].as_bool()), (Some(true), Some(true)));
        assert!(ok["steps"].as_array().unwrap().iter().all(|s| s["result"] == "pass"));
        let msg = &ok["message"];
        let m = canonical_evidence(msg["exp"].as_i64().unwrap(), "gpt2", msg["model_digest"].as_str().unwrap(), msg["nonce"].as_str().unwrap(), &h_req, &sha256_hex("응답".as_bytes()));
        assert_eq!(sha256_hex(m.as_bytes()), ok["message_sha256"].as_str().unwrap());
        let bad = evidence_view(&keys, "ext-ai", "r1", 1000.0, &pick, &h_req, "응답", Some("응답!"));
        let r: Vec<&str> = bad["steps"].as_array().unwrap().iter().map(|s| s["result"].as_str().unwrap()).collect();
        assert_eq!(r, ["pass", "pass", "pass", "pass", "pass", "block"]);
        let none = evidence_view(&keys, "ext-ai", "r1", 1000.0, &pick, &h_req, "응답", None);
        assert!(none["sig_ok"].is_null());

        let cap = capsule_view("r1", "가나다라마바사".as_bytes(), true);
        assert_eq!((cap["alg"].as_str(), cap["open_recv"].as_bool()), (Some("AES-128-GCM"), Some(false)));
        let (p, w0) = (cap["flip_at"].as_u64().unwrap() as usize, cap["window_start"].as_u64().unwrap() as usize);
        let at = (p - w0) * 2;
        let (o, r) = (cap["orig_hex"].as_str().unwrap(), cap["recv_hex"].as_str().unwrap());
        assert_eq!(u8::from_str_radix(&o[at..at + 2], 16).unwrap() ^ u8::from_str_radix(&r[at..at + 2], 16).unwrap(), 0x20);
        assert_eq!(capsule_view("r1", b"x", false)["open_recv"], true);
    }

    #[test]
    fn analysis_of_an_evidence_tamper_locates_the_change() {
        let keys = NodeKeys::new();
        let out = ModelLink::mock_generate("ext-ai", "질의", None);
        let stages = json!([{ "stage": "import", "result": "block" }]);
        let codes = vec!["D-EVI".to_string()];
        let f = Facts { req_id: "TM-1", now: 1000.0, terminal: "t", grade: "O", decision: "ALLOW_EXT", action: "BLOCK", codes: &codes,
                        route: Some("ext-ai"), stages: &stages, fail: Some("evidence"), prompt: "질의", attachments: json!([]),
                        model_prompt: "질의", req_bytes: 400 };
        let dp = DpMeta { outcome: "forced", reason: None, dp_reg_id: Some("dp-gpt2"), due: Some(1004.0) };
        let a = build_analysis(&keys, &f, Some(&out), Some(&dp));
        assert_eq!(a["received"].as_str().unwrap(), tamper_text(a["node_output"].as_str().unwrap()));
        assert_eq!(a["evidence"]["hash_match"], false);
        let k = a["deepprove"]["compare"]["first_mismatch"].as_u64().unwrap() as usize;
        assert_eq!(k, common_prefix(a["node_output"].as_str().unwrap(), a["received"].as_str().unwrap()));
        let states: Vec<&str> = a["hops"].as_array().unwrap().iter().map(|h| h["state"].as_str().unwrap()).collect();
        assert_eq!(states, ["ok", "ok", "ok", "ok", "block", "block"]);
        let mut store = AnalysisStore::default();
        store.put(a);
        assert_eq!(store.get("TM-1", 1003.0).unwrap()["deepprove"]["verify"], "pending");
        assert_eq!(store.get("latest", 1004.0).unwrap()["deepprove"]["code"], "A-OK");
    }

    /// 가짜 Ollama(/api/tags 한 번, /api/chat 한 번, chunked 응답)로 실제 HTTP 호출 경로를 탄다.
    #[test]
    fn ollama_link_reads_tags_and_chat_over_http() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for (i, conn) in listener.incoming().take(2).enumerate() {
                let mut s = conn.unwrap();
                // 본문까지 다 읽고 닫는다(안 읽은 데이터를 두고 닫으면 Windows 는 연결을 리셋한다)
                let mut got = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let n = s.read(&mut buf).unwrap();
                    got.extend_from_slice(&buf[..n]);
                    if let Some(h) = find(&got, b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&got[..h]).to_ascii_lowercase();
                        let len = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
                        if got.len() >= h + 4 + len {
                            break;
                        }
                    }
                    if n == 0 {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&got).to_string();
                let body = if i == 0 {
                    assert!(req.starts_with("GET /api/tags"));
                    json!({"models": [{"name": "gemma3:270m", "digest": "ab", "details": {"family": "gemma3", "parameter_size": "268M"}}]}).to_string()
                } else {
                    assert!(req.starts_with("POST /api/chat"));
                    json!({"message": {"content": " 진짜 답 "}, "prompt_eval_count": 5, "eval_count": 7}).to_string()
                };
                let chunked = format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n{chunked}").as_bytes());
            }
        });
        let link = ModelLink::new(Some(&format!("http://127.0.0.1:{port}")), None, None, false);
        let pick = link.pick_tag("ext-ai", Some("gemma3:270m"));
        assert_eq!(link.pick_tag("ext-ai", Some("gpt2")).reason, Some("model_missing"));
        let out = link.generate("ext-ai", "질의", pick);
        server.join().unwrap();
        assert_eq!((out.pick.name.as_str(), out.pick.backend, out.text.as_str()), ("gemma3:270m", "ollama", "진짜 답"));
        assert_eq!((out.pick.digest.as_str(), out.tokens_out), ("sha256:ab", Some(7)));

        let down = ModelLink::new(Some("http://127.0.0.1:9"), None, None, false);
        let p = down.pick("int-ai");
        assert_eq!((p.name.as_str(), p.backend, p.reason), ("int-sim", "mock", Some("unreachable")));
        assert!(ModelLink::new(Some("https://example.org"), None, None, false).mock);
        assert_eq!(ModelLink::new(None, None, None, true).pick("ext-ai").reason, Some("mock_mode"));
    }
}
