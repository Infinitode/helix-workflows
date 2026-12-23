/**
 * Helix Secrets 1.0.0 — Browser/WASM Deterministic Blob Masker, Exact Offset-Tracking Evasion Normalizer,
 * Candidate + Character-Span (`start`, `end`) Extractor, CRC32 Base62 Checksum Verifier, & 50-Feature Vectorizer (JS reference).
 * Owned by [OWNER]. Exact bit-for-bit Float32 & character-span parity with preprocess.py.
 */
"use strict";

const FEATURE_NAMES = [
  "len_chars",
  "log_len",
  "shannon_entropy",
  "norm_entropy",
  "upper_ratio",
  "lower_ratio",
  "digit_ratio",
  "special_ratio",
  "hex_char_ratio",
  "is_pure_hex",
  "char_class_count",
  "unique_char_ratio",
  "max_repeat_run_ratio",
  "sequential_step_ratio",
  "char_transition_ratio",
  "vowel_ratio_alpha",
  "has_strong_vendor_prefix",
  "has_medium_vendor_prefix",
  "is_valid_jwt_structure",
  "is_pem_private_key",
  "is_public_key_or_cert",
  "is_uuid_format",
  "is_hash_digest_context",
  "is_data_uri_or_asset",
  "is_placeholder_or_example",
  "is_url_userinfo_cred",
  "was_evasion_normalized",
  "is_unkeyed_bare_token",
  "key_has_secret_word",
  "key_has_password_word",
  "key_has_nonsecret_word",
  "line_has_auth_header",
  "file_is_test_or_fixture",
  "file_is_crypto_vector",
  "file_is_lock_or_minified",
  "file_is_config_or_env",
  "window_hex_peer_count",
  "camel_or_ident_score",
  "digit_letter_mix_ratio",
  "prefix_test_or_sandbox",
  "base64_trigger_decoded",
  "uppercase_key_assignment",
  "value_in_quotes",
  "human_password_likeness",
  "in_base64_block",
  "line_length_uniformity",
  "json_key_class",
  "has_valid_token_checksum",
  "repeated_in_doc_count",
  "window_fixture_marker_hits"
];

const B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const B62_IDX = Object.create(null);
for (let i = 0; i < B62.length; i++) B62_IDX[B62[i]] = i;

const CRC32_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC32_TABLE[n] = c >>> 0;
}

function crc32Ascii(str) {
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < str.length; i++) {
    const byte = str.charCodeAt(i) & 0xFF;
    crc = CRC32_TABLE[(crc ^ byte) & 0xFF] ^ (crc >>> 8);
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

function verifyCrc32Base62Token(val) {
  if (val.length === 40) {
    const pref = val.slice(0, 4);
    if (pref === "ghp_" || pref === "gho_" || pref === "ghu_" || pref === "ghs_" || pref === "ghr_" || pref === "npm_") {
      let acc = 0n;
      for (let i = 34; i < 40; i++) {
        const d = B62_IDX[val[i]];
        if (d === undefined) return 0.0;
        acc = acc * 62n + BigInt(d);
      }
      for (let i = 4; i < 34; i++) {
        if (B62_IDX[val[i]] === undefined) return 0.0;
      }
      const crc = BigInt(crc32Ascii(val.slice(4, 34)));
      return acc === crc ? 1.0 : -1.0;
    }
  }
  return 0.0;
}

const STRONG_PREFIX_RE = /^(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ABIA[0-9A-Z]{16}|ACCA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,80}|github_pat_[A-Za-z0-9_]{50,120}|glpat-[A-Za-z0-9_-]{18,64}|glsa_[A-Za-z0-9_]{32,64}|xox[baprs]-[0-9]{8,16}-[0-9A-Za-z-]{16,80}|xapp-1-[A-Za-z0-9-]{24,100}|sk_live_[0-9a-zA-Z]{18,80}|rk_live_[0-9a-zA-Z]{18,80}|whsec_[0-9a-zA-Z]{24,80}|SG\.[A-Za-z0-9_-]{18,40}\.[A-Za-z0-9_-]{30,80}|npm_[A-Za-z0-9]{30,50}|pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{35,160}|hf_[A-Za-z]{28,60}|sk-proj-[A-Za-z0-9_-]{30,180}|sk-ant-api03-[A-Za-z0-9_-]{30,160}|dop_v1_[0-9a-f]{64}|doo_v1_[0-9a-f]{64}|dor_v1_[0-9a-f]{64}|shpat_[0-9a-fA-F]{32}|shpss_[0-9a-fA-F]{32}|shpca_[0-9a-fA-F]{32}|shppa_[0-9a-fA-F]{32}|sq0csp-[0-9A-Za-z_-]{35,60}|sq0atp-[0-9A-Za-z_-]{20,50}|SK[0-9a-f]{32}|key-[0-9a-zA-Z]{32}|EAACEdEose0cBA[0-9A-Za-z]+|v[1234]\.(?:local|secret)\.[A-Za-z0-9_-]{24,}|k[1234]\.(?:local|secret|seal)\.[A-Za-z0-9_-]{24,}|AGE-SECRET-KEY-1[0-9A-Z]{50,}|1\/\/0[0-9A-Za-z_-]{40,}|hvs\.[A-Za-z0-9_-]{20,80}|PMAK-[0-9a-f]{24}-[0-9a-f]{34}|NRAK-[A-Z0-9]{27}|TlRMTVNTUA[A-Za-z0-9+/=]{16,}|dapi[a-z0-9]{32,64}|dckr_pat_[A-Za-z0-9_-]{27,80}|sk-[A-Za-z0-9]{32,64})$/;
const MEDIUM_PREFIX_RE = /^(?:AIza[0-9A-Za-z_-]{33,40}|S[ACNOPUX][A-Z2-7]{44,80}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|gsk_[A-Za-z0-9]{36,64}|r8_[A-Za-z0-9]{30,50}|pul-[a-f0-9]{36,48})$/;
const TEST_PREFIX_RE = /^(?:sk_test_|pk_test_|pk_live_|rk_test_|rzp_test_|test_|sandbox_|demo_|0x[0-9a-fA-F]{32,}[n]?$|(?:item|rs|resp|msg|chatcmpl|run|thread|file|ftjob|asst|batch|vs|IPY_MODEL)_[0-9a-zA-Z_-]{12,}|age1[0-9a-z]{20,})/i;
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

const PEM_PRIV_RE = /-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----(?:[\s\S]{32,4096}?-----END (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----|\\n[0-9A-Za-z+/=\\n]{32,4096})/g;
const PUB_OR_CERT_RE = /-----BEGIN (?:PUBLIC KEY|RSA PUBLIC KEY|CERTIFICATE|TRUSTED CERTIFICATE|CSR|CERTIFICATE REQUEST|PGP PUBLIC KEY BLOCK)-----|\bssh-(?:rsa|ed25519|dss)\s+AAAA[0-9A-Za-z+/=]+|\becdsa-sha2-nistp\d+\s+AAAA|\bage1[0-9a-z]{50,70}\b/i;

const URL_USERINFO_RE = /\b([a-zA-Z][a-zA-Z0-9+.-]{1,18}):\/\/([^/\s:@"'<>]{1,64}):([^@\s/"'<>]{4,128})@([A-Za-z0-9._%\[\]:-]+)/g;
const CURL_USER_RE = /(?:\bcurl\b[^\n]{0,160}?(?:-u|--user)\s+['"]?([^:\s'"]{1,64}):([^\s'"]{6,160})['"]?)/g;
const AUTH_HEADER_RE = /(?:authorization\s*[:=]\s*['"]?(?:bearer|basic|token|ntlm)\s+([A-Za-z0-9._~+/=-]{10,500}))|(?:['"](?:value|headers)['"]\s*:\s*['"](?:authorization:\s*)?(?:bearer|basic|ntlm)\s+([A-Za-z0-9._~+/=-]{10,500}))|(?:x-api-key\s*[:=]\s*['"]?([A-Za-z0-9._~+/=-]{12,256}))|(?:oauth_consumer_key=\\?['"]([A-Za-z0-9._~+/=-]{12,128})\\?['"])/gi;
const QUERY_SECRET_RE = /[?&](api[_-]?token|api[_-]?key|access[_-]?token|secret|auth[_-]?token|token|key|password|sig)=([A-Za-z0-9._~+%/-]{12,256})/gi;

const KEY_VAL_RE = /([A-Za-z_][A-Za-z0-9_.-]{1,63})\s*(?:=|:|=>|:=)\s*(['"]?)([^\s'",;}{()<>]{8,512})\2/g;
const QUOTED_KV_RE = /['"]?([A-Za-z_][A-Za-z0-9_.-]{1,63})['"]?\s*(?:=|:|=>|:=)\s*(?:\[\]byte\(\s*)?(['"])([^'"]{6,512})\2/g;

const BARE_TOKEN_RE = /(?<![A-Za-z0-9_/-])(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ABIA[0-9A-Z]{16}|ACCA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,80}|github_pat_[A-Za-z0-9_]{50,120}|glpat-[A-Za-z0-9_-]{18,64}|glsa_[A-Za-z0-9_]{32,64}|xox[baprs]-[0-9]{8,16}-[0-9A-Za-z-]{16,80}|xapp-1-[A-Za-z0-9-]{24,100}|sk_live_[0-9a-zA-Z]{18,80}|rk_live_[0-9a-zA-Z]{18,80}|whsec_[0-9a-zA-Z]{24,80}|SG\.[A-Za-z0-9_-]{18,40}\.[A-Za-z0-9_-]{30,80}|AIza[0-9A-Za-z_-]{33,40}|npm_[A-Za-z0-9]{30,50}|pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{35,160}|hf_[A-Za-z]{28,60}|sk-proj-[A-Za-z0-9_-]{30,180}|sk-ant-api03-[A-Za-z0-9_-]{30,160}|dop_v1_[0-9a-f]{64}|shpat_[0-9a-fA-F]{32}|shpss_[0-9a-fA-F]{32}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|v[1234]\.(?:local|secret)\.[A-Za-z0-9_-]{24,}|k[1234]\.(?:local|secret|seal)\.[A-Za-z0-9_-]{24,}|S[ACNOPUX][A-Z2-7]{44,80}|AGE-SECRET-KEY-1[0-9A-Z]{50,}|hvs\.[A-Za-z0-9_-]{20,80}|PMAK-[0-9a-f]{24}-[0-9a-f]{34}|NRAK-[A-Z0-9]{27})(?![A-Za-z0-9_])/g;

const PLACEHOLDER_RE = /(?:example|placeholder|your[_-]?|insert[_-]?|replace[_-]?|changeme|todo|dummy|sample|fake|mock|notareal|xxxx+|00000000|12345678|abcdef012345|0123456789abcdef|deadbeef|foobar|qpzry9x8gf2tvdw0s3jn54kh|do[_-]?not[_-]?use|<[A-Za-z0-9_.-]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|<%=?[^%]+%>|wJalrXUtnFEMI|IOSFODNN7EXAMPLE|\.\.\.$|^0x[0-9a-fA-F]{4,16}$|^\$2[aby]\$\d\d\$|([A-Za-z0-9])\1{9,})/i;
const LOCAL_EXAMPLE_HOST_RE = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|example\.(?:com|org|net)|myhost|db|postgres|mysql|redis|mongo)(?::\d+)?$/i;
const WEAK_LOCAL_PW_RE = /^(?:password|postgres|mysql|redis|mongo|admin|root|user|guest|test|dev|demo|secret|changeme|example|local|pass|123456|12345678|qwerty|foobar)$/i;
const ENUM_KEY_RE = /(?:^(?:ERROR_|STATUS_|ERR_|E_|SEC_E_|NTE_|NCrypt|CRYPT_|BCRYPT_|PKCS\d|KEY_BLOB)|_ERROR$|_STATUS$|NextToken$|PageToken$|ContinuationToken$)/i;

const FROZEN_FIXTURE_MARKERS = [
  "example", "sample", "dummy", "mock", "fake", "fixture", "placeholder",
  "test_vector", "testvector", "known_answer", "wycheproof", "changeme",
  "your_api_key", "your-api-key", "replace_me", "todo", "foobar", "deadbeef"
];

const BINARY_DATA_URI_B64_RE = /data:(?:image\/[A-Za-z0-9.+_-]+|font\/[A-Za-z0-9.+_-]+|audio\/[A-Za-z0-9.+_-]+|video\/[A-Za-z0-9.+_-]+|application\/(?:octet-stream|pdf|zip|gzip|wasm|x-font-[A-Za-z0-9.+_-]+|vnd\.ms-fontobject|font-woff2?))(?:;[A-Za-z0-9=._-]+)*;base64,[A-Za-z0-9+/=%_\s-]{64,}/gi;
const TEXT_DATA_URI_RE = /data:(?:application\/(?:json|[A-Za-z0-9.+_-]*\+json|x-yaml|yaml|xml|javascript|ecmascript|x-www-form-urlencoded)|text\/(?:plain|json|yaml|xml|javascript|csv|x-env|env))(?:;charset=[A-Za-z0-9._-]+)?(;base64)?,([^\s'"<>`]{8,8192})/gi;
const B64_CALL_RE = /(?:b64decode|urlsafe_b64decode|atob|fromBase64String|DecodeString|Base64\.decode64)\(\s*(['"])([A-Za-z0-9+/=_-]{16,512})\1|Buffer\.from\(\s*(['"])([A-Za-z0-9+/=_-]{16,512})\3\s*,\s*['"]base64(?:url)?['"]|\bbase64\s+(?:-d|--decode)\s*<<<?\s*(['"]?)([A-Za-z0-9+/=_-]{16,512})\5/gi;
const STANDALONE_B64_QUOTED_RE = /(['"])([A-Za-z0-9+/=_-]{24,320})\1/g;

const NB_MIME_BLOB_RE = /"(?:image\/(?:png|jpeg|gif|svg\+xml|webp)|application\/(?:pdf|vnd\.jupyter\.widget-[a-z0-9.+-]+|octet-stream)|text\/html)"\s*:\s*(?:\[(?:\s*"[^"]*"\s*,?)*\]|"[^"]{80,}")/gi;
const NB_CELL_META_LINE_RE = /^\s*"(?:id|model_id|style|layout|execution_count|jetTransient|colab)"\s*:\s*"(?:[0-9a-fA-F-]{8,36}|IPY_MODEL_[0-9a-fA-F]+)"\s*,?\s*$/;
const GOSUM_OR_DIGEST_LINE_RE = /(?:\bh1:[A-Za-z0-9+/]{43}=\s*$)|(?:@sha(?:256|384|512):[0-9a-fA-F]{64,128})|(?:\bsha(?:1|256|384|512)-[A-Za-z0-9+/]{27,}={0,2})/g;
const HASH_ONLY_KV_LINE_RE = /^\s*["']?(?:sha|sha1|sha256|sha384|sha512|md5|rev|commit|commit_sha|git_sha|integrity|checksum|digest|etag|node_id|tree_sha|parent_sha|blob_sha)["']?\s*(?:=|:)\s*["']?(?:sha\d+-)?[0-9a-fA-F]{32,128}["']?\s*[,;#]?.*$/i;
const PURE_B64_CHUNK_LINE_RE = /^\s*["']?[A-Za-z0-9+/]{60,80}={0,2}(?:\\n)?["']?\s*,?\s*$/;
const UNKEYED_LONG_B64_RUN_RE = /[A-Za-z0-9+/]{120,}={0,2}/g;

const B64_CLI_PIPE_RE = /(?:^|\s)(?:echo|printf)\s+['"]?([A-Za-z0-9+/=_-]{16,512})['"]?\s*\|\s*base64\s+(?:-d|--decode|-D)\b/g;
const B64_CLI_REDIRECT_RE = />\s*['"]?([^\s'">|;]{1,200})/;
const URL_PASSWORDONLY_RE = /[A-Za-z][A-Za-z0-9+.-]*:\/\/:([^@\/\s]{6,256})@/g;
const NPMRC_AUTH_RE = /\/\/[^\s]*?:\s*(?:_authToken|_auth|_password)\s*=\s*(?:\$\{)?([^\s"'}\]]{8,256})/;
const TRAILING_QUOTED_FRAG_RE = /(['"])((?:\\.|(?!\1)[^\\])*)\1[ \t]*(?:#[^\n]*|\/\/[^\n]*)$/;
const XML_SECRET_TAG_RE = /<([A-Za-z_][A-Za-z0-9_.\-]{1,40})>([^<>\s][^<>]{7,255})<\/\1>/g;
const PHP_DEFINE_RE = /define\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*,\s*['"]([^'"]{8,256})['"]\s*\)/g;
const COOKIE_JWT_RE = /(?:Set-Cookie|Cookie)\s*:\s*([A-Za-z0-9_.\-]{1,40})=([A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/g;
const K8S_NAME_RE = /name\s*[:=]\s*['"]?([A-Za-z0-9_.\-]{2,64})/g;
const SECRET_KEY_RE = /(?:secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth|bearer|credential|passwd|password|pwd|passphrase|signing[_-]?key|webhook[_-]?secret|dsn|conn_str|paserk|nkey|seed|assertion|consumer_key|accountkey|sharedsecret)/i;
const PASSWORD_KEY_RE = /(?:password|passwd|pwd|passphrase)/i;
const NONSECRET_KEY_RE = /(?:public[-_]?key|pubkey|recipient|ownedby|charset|alphabet|cert|uuid|guid|(?<![a-z])id$|_id$|item_id|model_id|sha1|sha256|sha384|sha512|md5|hash|digest|checksum|integrity|commit|rev$|revision|version|url$|uri$|endpoint|host|domain|bucket|region|arn|path|file|dir|handler|adapter|provider|middleware|name$|title|label|model|schema|type$|algorithm|alg$|header$|timeout|port|role|user$|username|email|style$|layout$|nonce|salt|iv$|tag$|tokenizer|gx$|gy$)/i;
const HASH_CTX_RE = /(?:sha1|sha256|sha384|sha512|md5|integrity|checksum|digest|commit|\brev\b|etag|fingerprint|sri|subresource|git_sha|\bh1:)/i;
const ASSET_CTX_RE = /(?:data:image\/|data:font\/|data:audio\/|data:video\/|data:application\/(?:pdf|octet-stream|wasm|zip|gzip|x-font|font-woff|vnd\.ms-fontobject)|IPY_MODEL_|vnd\.jupyter\.widget|sourceMappingURL|chunkFilename|\.chunk\.js|webpack|<svg\b|viewBox|path\s+d=)/i;
const TEST_FILE_RE = /(?:^|\/)(?:test|tests|__tests__|spec|specs|fixtures?|mocks?|examples?|samples?|docs?|testdata|benchmark|codegen|templates?)(?:\/|$)|(?:\.test\.|\.spec\.|_test\.|test_|readme\.md|changelog\.md|\.rst$|\.tpl$|\.hbs$|\.mustache$|\.jinja2?$)/i;
const CRYPTO_VEC_RE = /(?:wycheproof|cavp|nist|known[-_ ]answer|test[-_ ]?vectors?|\bkat\b|aes[_-]?gcm|chacha20|ed25519|x25519|hkdf|ecdsa|secp256|curve25519|weierstrass)/i;
const LOCK_MIN_RE = /(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|Cargo\.toml|poetry\.lock|go\.sum|actions-lock\.json|\.pre-commit-config\.yaml|\.min\.css$|\.map$|\.svg$)/i;
const CONFIG_ENV_RE = /(?:\.env(?:\.|$)|\.tfvars$|\.ini$|\.conf$|\.cfg$|\.properties$|\.creds$|\.bash_history$|docker[-_]?config\.json|kind:\s*Secret|stringData:)/i;

const ZW_RE = /[\u200b\u200c\u200d\u2060\ufeff]/g;
const INLINE_COMMENT_RE = /\/\*[^*]{0,80}\*\//g;
const CONCAT_DOUBLE_RE = /"([^"\n]{1,180})"\s*\+\s*"([^"\n]{1,180})"/g;
const CONCAT_SINGLE_RE = /'([^'\n]{1,180})'\s*\+\s*'([^'\n]{1,180})'/g;
const HEX_OR_UNI_ESC_RE = /\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})/g;
const PCT_ENC_RE = /%([0-9a-fA-F]{2})/g;
const ESC_QUOTES_RE = /\\"|\\'|&#34;|&quot;/g;
const NB_UNWRAP_RE = /\\"|\\'|\\n/g;
const LONG_HEX_RE = /\b[0-9a-fA-F]{32,128}\b/g;

function codepointLength(s) {
  let cnt = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s.length) {
      const c2 = s.charCodeAt(i + 1);
      if (c2 >= 0xDC00 && c2 <= 0xDFFF) i++;
    }
    cnt++;
  }
  return cnt;
}

function shannonEntropy(s) {
  const cps = Array.from(s);
  const n = cps.length;
  if (n <= 1) return 0.0;
  const counts = Object.create(null);
  for (let i = 0; i < n; i++) {
    const ch = cps[i];
    counts[ch] = (counts[ch] || 0) + 1;
  }
  let ent = 0.0;
  for (const k in counts) {
    const p = counts[k] / n;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function b64DecodeBytes(str) {
  const clean = str.replace(/-/g, "+").replace(/_/g, "/").replace(/[^A-Za-z0-9+/=]/g, "");
  if (typeof Buffer !== "undefined") {
    return Uint8Array.from(Buffer.from(clean, "base64"));
  }
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function checkJwt(val) {
  if (!val.startsWith("eyJ")) return false;
  const parts = val.split(".");
  if (parts.length < 2 || Math.min(parts[0].length, parts[1].length) < 6) return false;
  const hdr = parts[0];
  const pad = "=".repeat((4 - (hdr.length % 4)) % 4);
  try {
    const bytes = b64DecodeBytes(hdr + pad);
    let raw = "";
    for (let i = 0; i < bytes.length; i++) raw += String.fromCharCode(bytes[i]);
    return raw.includes('"alg"') || raw.includes('"typ"') || raw.includes('"enc"');
  } catch (_e) {
    return false;
  }
}

function decodeAsciiB64(val) {
  if (val.length < 16 || val.length > 4096) return null;
  if (!/^[A-Za-z0-9+/=_-]+$/.test(val)) return null;
  const pad = "=".repeat((4 - (val.length % 4)) % 4);
  try {
    const b = b64DecodeBytes(val + pad);
    if (!b || b.length === 0) return null;
    let txt = "";
    for (let i = 0; i < b.length; i++) {
      const c = b[i];
      if (c < 9 || (c > 13 && c < 32) || c > 126) return null;
      txt += String.fromCharCode(c);
    }
    return txt;
  } catch (_e) {
    return null;
  }
}

function tryDecodeB64Secret(val) {
  if (val.length < 16 || val.length > 360) return null;
  let txt = decodeAsciiB64(val);
  if (!txt) return null;
  txt = txt.trim();
  if (txt.length < 10) return null;
  if (STRONG_PREFIX_RE.test(txt) || MEDIUM_PREFIX_RE.test(txt)) return txt;
  BARE_TOKEN_RE.lastIndex = 0;
  const bm = BARE_TOKEN_RE.exec(txt);
  BARE_TOKEN_RE.lastIndex = 0;
  if (bm) return bm[1];
  const colonIdx = txt.indexOf(":");
  if (colonIdx !== -1 && !txt.includes(" ")) {
    const u = txt.slice(0, colonIdx);
    const p = txt.slice(colonIdx + 1);
    if (u.length >= 1 && u.length <= 48 && p.length >= 8 && !PLACEHOLDER_RE.test(p)) {
      return p;
    }
  }
  return null;
}

function sameLenMask(orig, prefix = " ") {
  if (!orig.includes("\n")) {
    const padN = Math.max(0, orig.length - prefix.length);
    return (prefix + " ".repeat(padN)).slice(0, orig.length);
  }
  const chars = new Array(orig.length);
  for (let i = 0; i < orig.length; i++) {
    chars[i] = orig.charCodeAt(i) === 10 ? "\n" : " ";
  }
  for (let p = 0; p < prefix.length && p < chars.length; p++) {
    if (chars[p] !== "\n") chars[p] = prefix[p];
  }
  return chars.join("");
}

function maskNonSecretBlobs(text, filename = "") {
  if (!text) return "";
  let s = text;
  if (s.includes("base64,") && s.includes("data:")) {
    BINARY_DATA_URI_B64_RE.lastIndex = 0;
    s = s.replace(BINARY_DATA_URI_B64_RE, (m) => sameLenMask(m, "data:masked_blob"));
  }
  if (filename.toLowerCase().endsWith(".ipynb") || (s.includes('"cell_type"') && s.includes('"outputs"'))) {
    NB_MIME_BLOB_RE.lastIndex = 0;
    s = s.replace(NB_MIME_BLOB_RE, (m) => sameLenMask(m, '"masked_mime":""'));
  }
  return s;
}

function applyOffsetSub(s, off, regex, replFn) {
  regex.lastIndex = 0;
  const outChars = [];
  const outOff = [];
  let last = 0;
  let changed = false;
  let m;
  while ((m = regex.exec(s)) !== null) {
    const a = m.index;
    const b = a + m[0].length;
    if (a > last) {
      outChars.push(s.slice(last, a));
      for (let k = last; k < a; k++) outOff.push(off[k]);
    }
    const rep = replFn(m);
    if (rep !== m[0]) changed = true;
    if (rep.length > 0) {
      const spanLo = a < b ? off[a][0] : (a > 0 ? off[a - 1][1] : 0);
      const spanHi = a < b ? off[b - 1][1] : spanLo;
      outChars.push(rep);
      for (let r = 0; r < rep.length; r++) outOff.push([spanLo, spanHi]);
    }
    last = b;
    if (m[0].length === 0) regex.lastIndex++;
  }
  regex.lastIndex = 0;
  if (!changed) return [s, off, false];
  if (last < s.length) {
    outChars.push(s.slice(last));
    for (let k = last; k < s.length; k++) outOff.push(off[k]);
  }
  return [outChars.join(""), outOff, true];
}

const COMMENT_KV_RE = /([A-Za-z0-9_]{3,})\s*[:=]\s*['"]?([^\s'"]{8,256})/g;
const COMMENT_TOKEN_RE = /[A-Za-z0-9._~+/=_-]{12,256}/g;

// 2.0.0: keep an inline /* ... */ body scannable when it carries a credential shape.
function commentBodyHasCredentialShape(body) {
  if (body.length < 6) return false;
  const inner = body.slice(2, body.length - 2);
  if (!inner) return false;
  COMMENT_KV_RE.lastIndex = 0;
  let m;
  while ((m = COMMENT_KV_RE.exec(inner)) !== null) {
    const key = m[1], val = m[2];
    if ((SECRET_KEY_RE.test(key) || PASSWORD_KEY_RE.test(key)) && !PLACEHOLDER_RE.test(val)) return true;
  }
  COMMENT_TOKEN_RE.lastIndex = 0;
  while ((m = COMMENT_TOKEN_RE.exec(inner)) !== null) {
    const tok = m[0];
    if (STRONG_PREFIX_RE.test(tok) || MEDIUM_PREFIX_RE.test(tok)) return true;
    if (tok.length >= 24 && shannonEntropy(tok) >= 3.5) return true;
  }
  return false;
}

function normalizeLineWithOffsets(line, baseOff = null, baseStart = 0) {
  let s = line;
  let isPlainAscii = true;
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) > 127) { isPlainAscii = false; break; }
  }
  if (
    isPlainAscii &&
    !s.includes("/*") &&
    !s.includes("\\") &&
    !s.includes("%") &&
    !s.includes("&") &&
    !(s.includes("+") && (s.includes('"') || s.includes("'")))
  ) {
    return [s, baseOff, false];
  }

  let off = baseOff ? baseOff.slice() : Array.from({ length: s.length }, (_, k) => [baseStart + k, baseStart + k + 1]);
  let changed = false;

  ZW_RE.lastIndex = 0;
  if (ZW_RE.test(s)) {
    ZW_RE.lastIndex = 0;
    let out = "";
    const no = [];
    for (let i = 0; i < s.length; i++) {
      const code = s.charCodeAt(i);
      if (code === 0x200b || code === 0x200c || code === 0x200d || code === 0x2060 || code === 0xfeff) {
        changed = true;
      } else {
        out += s[i];
        no.push(off[i]);
      }
    }
    s = out;
    off = no;
  }
  ZW_RE.lastIndex = 0;

  let hasFw = false;
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code >= 0xFF01 && code <= 0xFF5E) { hasFw = true; break; }
  }
  if (hasFw) {
    let out = "";
    for (let i = 0; i < s.length; i++) {
      const code = s.charCodeAt(i);
      out += (code >= 0xFF01 && code <= 0xFF5E) ? String.fromCharCode(code - 0xFEE0) : s[i];
    }
    s = out;
    changed = true;
  }

  if (s.includes("/*") && s.includes("*/")) {
    const chars = s.split("");
    let chg = false;
    INLINE_COMMENT_RE.lastIndex = 0;
    let m;
    while ((m = INLINE_COMMENT_RE.exec(s)) !== null) {
      const body = m[0], a = m.index;
      const idxs = commentBodyHasCredentialShape(body)
        ? [a, a + 1, a + body.length - 2, a + body.length - 1]
        : Array.from({ length: body.length }, (_, k) => a + k);
      for (const i of idxs) {
        if (i >= 0 && i < chars.length && chars[i] !== " ") { chars[i] = " "; chg = true; }
      }
    }
    if (chg) { s = chars.join(""); changed = true; }
  }

  if (s.includes("\\x") || s.includes("\\u")) {
    const [s2, o2, chg] = applyOffsetSub(s, off, HEX_OR_UNI_ESC_RE, (m) => {
      const code = parseInt(m[1] || m[2], 16);
      return (code >= 32 && code <= 126) ? String.fromCharCode(code) : m[0];
    });
    s = s2; off = o2; changed = changed || chg;
  }

  if (s.includes("%")) {
    PCT_ENC_RE.lastIndex = 0;
    if (PCT_ENC_RE.test(s)) {
      const [s2, o2, chg] = applyOffsetSub(s, off, PCT_ENC_RE, (m) => {
        const code = parseInt(m[1], 16);
        return (code >= 33 && code <= 126) ? String.fromCharCode(code) : m[0];
      });
      s = s2; off = o2; changed = changed || chg;
    }
    PCT_ENC_RE.lastIndex = 0;
  }

  if (s.includes('\\"') || s.includes("\\'") || s.includes("&#34;") || s.includes("&quot;")) {
    const [s2, o2, chg] = applyOffsetSub(s, off, ESC_QUOTES_RE, (m) => (m[0] === "\\'" ? "'" : '"'));
    s = s2; off = o2; changed = changed || chg;
  }

  if (s.includes("+") && (s.includes('"') || s.includes("'"))) {
    const pairs = [[CONCAT_DOUBLE_RE, '"'], [CONCAT_SINGLE_RE, "'"]];
    for (let pass = 0; pass < 4; pass++) {
      let stepChg = false;
      for (let pi = 0; pi < pairs.length; pi++) {
        const cre = pairs[pi][0];
        const qch = pairs[pi][1];
        cre.lastIndex = 0;
        const outC = [];
        const outO = [];
        let last = 0;
        let localChg = false;
        let m;
        while ((m = cre.exec(s)) !== null) {
          const a = m.index;
          const b = a + m[0].length;
          if (a > last) {
            outC.push(s.slice(last, a));
            for (let k = last; k < a; k++) outO.push(off[k]);
          }
          const g1 = m[1];
          const g2 = m[2];
          const g1S = a + 1;
          const g1E = g1S + g1.length;
          const g2E = b - 1;
          const g2S = g2E - g2.length;
          outC.push(qch + g1 + g2 + qch);
          outO.push(off[a]);
          for (let k = g1S; k < g1E; k++) outO.push(off[k]);
          for (let k = g2S; k < g2E; k++) outO.push(off[k]);
          outO.push(off[b - 1]);
          last = b;
          localChg = true;
        }
        cre.lastIndex = 0;
        if (localChg) {
          if (last < s.length) {
            outC.push(s.slice(last));
            for (let k = last; k < s.length; k++) outO.push(off[k]);
          }
          s = outC.join("");
          off = outO;
          stepChg = true;
          changed = true;
        }
      }
      if (!stepChg) break;
    }
  }
  return [s, off, changed];
}

function normalizeLineEvasions(line) {
  const [s, _off, chg] = normalizeLineWithOffsets(line);
  return [s, chg];
}

const URL_USERINFO_ANY_RE = /:\/\/([^:@\/\s]+):([^@\/\s]+)@/;
const CURL_PAIR_ANY_RE = /\bcurl\b[^\n]*?\s-u\s+\S+:(\S+)/;
const QUERY_CRED_ANY_RE = /[?&]([A-Za-z0-9_.-]{2,40})=([^&\s"']{8,512})/;
const NPMRC_AUTH_ANY_RE = /\/\/[^\s]*?:\s*_auth(?:Token|oken)?\s*=\s*([^\s"'}\]]{8,})/;

function canonicalizeCandidateKeys(cands) {
  for (const c of cands) {
    // /g regexes keep state between calls: reset before every use in this post-pass
    URL_PASSWORDONLY_RE.lastIndex = 0; COOKIE_JWT_RE.lastIndex = 0; K8S_NAME_RE.lastIndex = 0;
    const rl = String(c.raw_line || "");
    const v = String(c.value || "");
    if (!rl || !v) continue;
    let m = URL_PASSWORDONLY_RE.exec(rl);
    if (m && m[1] === v) { c.key = "url_userinfo_password"; continue; }
    m = URL_USERINFO_ANY_RE.exec(rl);
    if (m && m[2] === v) { c.key = "url_userinfo_password"; continue; }
    m = CURL_PAIR_ANY_RE.exec(rl);
    if (m && m[1] === v) { c.key = "curl_user_password"; continue; }
    m = NPMRC_AUTH_ANY_RE.exec(rl);
    if (m && m[1] === v) { c.key = "npm_auth_token"; continue; }
    QUERY_CRED_ANY_RE.lastIndex = 0;
    m = QUERY_CRED_ANY_RE.exec(rl);
    if (m && m[2] === v && SECRET_KEY_RE.test(m[1])) { c.key = m[1]; c.is_url_cred = true; continue; }
    m = COOKIE_JWT_RE.exec(rl);
    if (m && m[2] === v) { c.key = "cookie_" + m[1]; continue; }
    if (["value", ""].includes(String(c.key || "").toLowerCase())) {
      const win = String(c.window_text || "");
      K8S_NAME_RE.lastIndex = 0;
      let nm;
      while ((nm = K8S_NAME_RE.exec(win)) !== null) {
        if (SECRET_KEY_RE.test(nm[1])) { c.key = "k8s_" + nm[1]; break; }
      }
    }
  }
  return cands;
}

const KNOWN_TEST_VECTORS = new Set(["9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"]);
const JWT_DEMO_SIGNATURE = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
const FIXTURE_PREFIX_RE = /^(?:test|dummy|fake|mock|sample|example)-/i;
const DYNAMIC_KEYS = new Set(["kid", "n", "e", "x5t", "x5c", "kty", "use", "alg"]);

function suppressCandidate(c) {
  const v = String(c.value || "");
  const win = String(c.window_text || "");
  const key = String(c.key || "").toLowerCase();
  if (v.startsWith("AIza") && ["authDomain", "firebaseConfig", "projectId", "firebaseapp.com", "maps.googleapis.com", "googleapis.com/maps"].some(mk => win.includes(mk))) return true;
  if (win.includes('"kty"') && DYNAMIC_KEYS.has(key) && /^[A-Za-z0-9_-]{16,}$/.test(v)) return true;
  if (v.includes(JWT_DEMO_SIGNATURE) || KNOWN_TEST_VECTORS.has(v)) return true;
  if (FIXTURE_PREFIX_RE.test(v) && (win.includes("assert") || win.includes("def test") || win.includes("expect("))) return true;
  if (key.startsWith("authorization") && v.length <= 24 && !/[=+/]/.test(v)
      && !(/[A-Z]/.test(v) && /[a-z]/.test(v) && /\d/.test(v))
      && (win.includes("assert") || win.includes("def test") || win.includes("expect("))) return true;
  if (key.startsWith("var_") && /[.()\[\]]/.test(v)) return true;
  return false;
}

const PASSWORD_HASH_RE = /^\$(?:argon2(?:id|i|d)?\$|2[abxy]\$|6\$|5\$|scrypt\$|pbkdf2|balloon\$|yescrypt\$)/;
const DOTTED_EXPR_RE = /^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$/;
const DOTTED_ANY_RE = /^\$?&?[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$/;
const NON_ASCII_RE = /[^\x00-\x7F]/;
function notACredentialValue(c) {
  const v = String(c.value || "");
  if (!v || c.is_pem_priv) return false;
  if (PASSWORD_HASH_RE.test(v)) return true;
  const fn = String(c.filename || "").toLowerCase();
  if (["i18nkey", "translationkey", "labelkey", "descriptionkey", "messagekey"].includes(String(c.key || "").toLowerCase())) return true;
  if (/^[A-Za-z0-9_]+Query$/.test(v) && !/\d/.test(v)) return true;
  if (v.includes("(") || v.includes(")")) return true;
  if (v.includes("/") && /\.(?:xml|json|properties|ya?ml|txt|jar|class)$/i.test(v)) return true;
  if (v.length < 24 && String(c.key || "").toLowerCase().includes(v.toLowerCase())) return true;
  const looksPem = !!c.is_pem_priv || v.startsWith("-----BEGIN ");
  if (looksPem && (fn.endsWith("_test.go") || fn.endsWith("_test.py") || fn.endsWith("_test.js")
      || fn.endsWith("_test.ts") || fn.endsWith("_test.rb") || fn.endsWith(".test.js")
      || fn.endsWith(".test.ts") || fn.startsWith("test_") || fn.includes("/test/")
      || fn.includes("/tests/"))) return true;
  if (v.length > 8 && (/[ \t]/.test(v) || v.includes("\n"))) return true;
  if (NON_ASCII_RE.test(v) && !/\d/.test(v)) return true;
  if (DOTTED_EXPR_RE.test(v) && !/\d/.test(v)) return true;
  return false;
}

const FIXTURE_PATH_RE = /(?:^|\/)(?:tests?|testdata|test[-_]?resources?|fixtures?|__fixtures__|examples?|samples?|docs?)\/|(?:_test\.|\.test\.|\.spec\.|^test_|Tests?\.(?:java|kt|scala)$|IT\.(?:java|kt|scala)$|\.t$)/i;
const CONFIG_EXT_RE = /\.(?:ya?ml|toml|ini|cfg|conf|json|md|markdown)$/i;
const LOCALIZED_PROPERTIES_PATH_RE = /(^|[\/_.-])(?:messages?|i18n|l10n|locales?)([\/_.-]|$)/i;
function configFixtureNotLease(c) {
  const fn = String(c.filename || ""); const v = String(c.value || "");
  if (!fn || !v) return false;
  if (!FIXTURE_PATH_RE.test("/" + fn) && !FIXTURE_PATH_RE.test(fn)) return false;

  if (c.is_pem_priv || v.startsWith("-----BEGIN ")) return false;
  if (STRONG_PREFIX_RE.test(v) || MEDIUM_PREFIX_RE.test(v)) return false;
  return true;
}

function v3DevFixtureSuppression(c) {
  const fn = String(c.filename || ""); const v = String(c.value || ""); const key = String(c.key || "");
  if (fn.toLowerCase().endsWith(".properties") && LOCALIZED_PROPERTIES_PATH_RE.test(fn)
      && v && !c.is_pem_priv && !v.startsWith("-----BEGIN ")
      && !STRONG_PREFIX_RE.test(v) && !MEDIUM_PREFIX_RE.test(v)) {
    // Preserve secret/password-labelled entries even in message bundles.
    if (SECRET_KEY_RE.test(key) || PASSWORD_KEY_RE.test(key)) return configFixtureNotLease(c);
    return true;
  }
  return configFixtureNotLease(c);
}

class SecretsPreprocessor {
  constructor(rulesObj = null, policyVersion = "current") {
    if (policyVersion !== "current" && policyVersion !== "v3-dev") {
      throw new Error("policyVersion must be 'current' or 'v3-dev'");
    }
    this.policyVersion = policyVersion;
    this.rules = rulesObj || {};
  }

  extractCandidates(text, filename = "", diagnosticSink = null) {
    if (!text) return [];

    const maskedText = maskNonSecretBlobs(text, filename);
    const nTxt = maskedText.length;
    let hadMultilineConcat = false;

    const splitLines = maskedText.split("\n");
    const rawLines = [];
    let pos = 0;
    for (let li = 0; li < splitLines.length; li++) {
      const sp = splitLines[li];
      const lnEnd = pos + sp.length;
      const spClean = sp.endsWith("\r") ? sp.slice(0, -1) : sp;
      rawLines.push([pos, spClean]);
      pos = lnEnd + 1;
    }
    if (rawLines.length > 1 && rawLines[rawLines.length - 1][1] === "" && maskedText.endsWith("\n")) {
      rawLines.pop();
    }

    const mergedLines = [];
    let i = 0;
    const nRaw = rawLines.length;
    while (i < nRaw) {
      const lnStartOff = rawLines[i][0];
      let cur = rawLines[i][1];
      let curOff = null;
      const startLn = i + 1;
      let continued = false;
      while ((i + 1) < nRaw && cur.length < 4000) {
        const rtrimCur = cur.replace(/\s+$/, "");
        if (cur.endsWith("\\")) {
          if (curOff === null) {
            curOff = new Array(cur.length);
            for (let k = 0; k < cur.length; k++) curOff[k] = [lnStartOff + k, lnStartOff + k + 1];
          }
          const nxtBase = rawLines[i + 1][0];
          const nxt = rawLines[i + 1][1];
          const nxtTrim = nxt.replace(/^\s+/, "");
          const lstripN = nxt.length - nxtTrim.length;
          cur = cur.slice(0, -1) + nxtTrim;
          curOff = curOff.slice(0, -1);
          for (let k = 0; k < nxtTrim.length; k++) curOff.push([nxtBase + lstripN + k, nxtBase + lstripN + k + 1]);
          i += 1;
          continued = true;
        } else if ((rtrimCur.includes("#") || rtrimCur.includes("//")) && TRAILING_QUOTED_FRAG_RE.exec(cur)
                   && /^["']/.test(rawLines[i + 1][1].replace(/^\s+/, ""))) {
          // 2.0.0: `key = "frag" # note` + a quoted continuation line is one value.
          const frag = TRAILING_QUOTED_FRAG_RE.exec(cur);
          const nxt = rawLines[i + 1][1];
          const nxtTrim = nxt.replace(/^\s+/, "");
          const lstripN = nxt.length - nxtTrim.length;
          const q = nxtTrim[0];
          const bodyRe = new RegExp("^((?:\\\\.|[^\\\\" + (q === "]" ? "\\]" : q) + "])*)");
          const mBody = bodyRe.exec(nxtTrim.slice(1));
          if (frag && mBody && mBody[1]) {
            if (curOff === null) {
              curOff = new Array(cur.length);
              for (let k = 0; k < cur.length; k++) curOff[k] = [lnStartOff + k, lnStartOff + k + 1];
            }
            const cut = frag.index + frag[1].length + frag[2].length;
            const body = mBody[1];
            const bodyBase = rawLines[i + 1][0] + lstripN + 1;
            const closeOff = bodyBase + body.length;
            curOff = curOff.slice(0, cut);
            for (let k = 0; k < body.length; k++) curOff.push([bodyBase + k, bodyBase + k + 1]);
            curOff.push([closeOff, closeOff + 1]);
            cur = cur.slice(0, cut) + body + q;
            i += 1;
            continued = true;
            hadMultilineConcat = true;
          } else {
            break;
          }
        } else if (rtrimCur.endsWith("+") && (rtrimCur.includes('"') || rtrimCur.includes("'"))) {
          const nxtBase = rawLines[i + 1][0];
          const nxt = rawLines[i + 1][1];
          const nxtTrim = nxt.replace(/^\s+/, "");
          const lstripN = nxt.length - nxtTrim.length;
          if (nxtTrim.startsWith('"') || nxtTrim.startsWith("'")) {
            if (curOff === null) {
              curOff = new Array(cur.length);
              for (let k = 0; k < cur.length; k++) curOff[k] = [lnStartOff + k, lnStartOff + k + 1];
            }
            const plusEnd = curOff.length > 0 ? curOff[curOff.length - 1][1] : nxtBase;
            cur = cur + " " + nxtTrim;
            curOff.push([plusEnd, plusEnd]);
            for (let k = 0; k < nxtTrim.length; k++) curOff.push([nxtBase + lstripN + k, nxtBase + lstripN + k + 1]);
            i += 1;
            continued = true;
            hadMultilineConcat = true;
          } else {
            break;
          }
        } else {
          break;
        }
      }
      mergedLines.push([startLn, cur, curOff, lnStartOff, continued]);
      i += 1;
    }

    const candidates = [];
    const seenSpans = new Set();

    const mCount = mergedLines.length;
    const isPureB64Ln = new Array(mCount);
    for (let k = 0; k < mCount; k++) {
      isPureB64Ln[k] = PURE_B64_CHUNK_LINE_RE.test(mergedLines[k][1]);
    }
    const inB64BlockArr = new Array(mCount).fill(false);
    for (let idx = 0; idx < mCount; idx++) {
      if (isPureB64Ln[idx]) {
        const lo = Math.max(0, idx - 2);
        const hi = Math.min(mCount, idx + 3);
        let cnt = 0;
        for (let k = lo; k < hi; k++) if (isPureB64Ln[k]) cnt++;
        if (cnt >= 2) inB64BlockArr[idx] = true;
      }
    }

    if (maskedText.includes("PRIVATE KEY-----")) {
      PEM_PRIV_RE.lastIndex = 0;
      let m;
      while ((m = PEM_PRIV_RE.exec(maskedText)) !== null) {
        const block = m[0];
        const cStart = m.index;
        const cEnd = cStart + block.length;
        let lnNo = 1;
        for (let p = 0; p < cStart; p++) {
          if (maskedText.charCodeAt(p) === 10) lnNo++;
        }
        const firstLine = block.split("\n")[0];
        candidates.push({
          line: lnNo,
          start: cStart,
          end: cEnd,
          key: "pem_block",
          value: block.slice(0, 240),
          raw_line: firstLine.slice(0, 300),
          window_text: block.slice(0, 300),
          window_lens: [firstLine.length],
          in_b64_block: false,
          filename,
          is_pem_priv: true,
          is_url_cred: false,
          url_local_host: false,
          was_normalized: false,
          is_unkeyed: false,
          b64_decoded: false,
          in_quotes: false
        });
        seenSpans.add(`${lnNo}::${block.slice(0, 32)}`);
      }
      PEM_PRIV_RE.lastIndex = 0;
    }

    const isIpynb = filename.toLowerCase().endsWith(".ipynb") || (maskedText.includes('"cell_type"') && maskedText.includes('"outputs"'));

    for (let idx = 0; idx < mCount; idx++) {
      const lnNo = mergedLines[idx][0];
      let rawLn = mergedLines[idx][1];
      const rawOff = mergedLines[idx][2];
      const lnBase = mergedLines[idx][3];
      const wasLc = mergedLines[idx][4];

      if (NB_CELL_META_LINE_RE.test(rawLn) || HASH_ONLY_KV_LINE_RE.test(rawLn)) continue;
      GOSUM_OR_DIGEST_LINE_RE.lastIndex = 0;
      if (GOSUM_OR_DIGEST_LINE_RE.test(rawLn) && !rawLn.includes("PRIVATE KEY")) {
        GOSUM_OR_DIGEST_LINE_RE.lastIndex = 0;
        rawLn = rawLn.replace(GOSUM_OR_DIGEST_LINE_RE, (m) => " ".repeat(m.length));
        if (!rawLn.trim()) continue;
      }
      if (inB64BlockArr[idx] && !rawLn.includes("PRIVATE KEY")) continue;

      const scanUnits = [];
      if (rawLn.length > 4096) {
        const lim = Math.min(rawLn.length, 1048576);
        const step = 3840;
        for (let k = 0; k < lim; k += step) {
          const ke = Math.min(lim, k + 4096);
          scanUnits.push([rawLn.slice(k, ke), rawOff ? rawOff.slice(k, ke) : null, lnBase + k, false]);
          if (ke >= lim) break;
        }
      } else {
        scanUnits.push([rawLn, rawOff, lnBase, false]);
      }

      const strp = rawLn.trim();
      if (isIpynb && strp.startsWith('"') && (strp.includes('\\"') || strp.includes("\\'") || strp.includes("\\n"))) {
        const lPad = rawLn.length - rawLn.replace(/^\s+/, "").length;
        const u = strp.replace(/,+$/, "").replace(/\s+$/, "");
        if (u.length >= 2 && u[0] === '"' && u[u.length - 1] === '"') {
          let subS = rawLn.slice(lPad + 1, lPad + u.length - 1);
          let subO = rawOff ? rawOff.slice(lPad + 1, lPad + u.length - 1) : Array.from({ length: u.length - 2 }, (_, q) => [lnBase + lPad + 1 + q, lnBase + lPad + 2 + q]);
          const [unwS, unwO] = applyOffsetSub(subS, subO, NB_UNWRAP_RE, (m) => (m[0] === "\\n" ? "\n" : (m[0] === "\\'" ? "'" : '"')));
          scanUnits.push([unwS, unwO, lnBase + lPad + 1, false]);
        }
      }

      if (rawLn.includes("data:")) {
        TEXT_DATA_URI_RE.lastIndex = 0;
        let dm;
        while ((dm = TEXT_DATA_URI_RE.exec(rawLn)) !== null) {
          const isB64Uri = Boolean(dm[1]);
          const payRaw = dm[2];
          const ps = dm.index + dm[0].length - payRaw.length;
          const pe = ps + payRaw.length;
          const spanTup = ps < pe ? (rawOff ? [rawOff[ps][0], rawOff[pe - 1][1]] : [lnBase + ps, lnBase + pe]) : [0, 0];
          if (isB64Uri) {
            const decTxt = decodeAsciiB64(payRaw);
            if (decTxt) {
              const decOff = new Array(decTxt.length).fill(spanTup);
              scanUnits.push([decTxt, decOff, spanTup[0], true]);
            }
          } else {
            scanUnits.push([payRaw, rawOff ? rawOff.slice(ps, pe) : null, lnBase + ps, false]);
          }
        }
        TEXT_DATA_URI_RE.lastIndex = 0;
      }

      const rawLowCheck = rawLn.toLowerCase();
      if (rawLowCheck.includes("b64") || rawLn.includes("atob") || rawLowCheck.includes("base64")) {
        B64_CALL_RE.lastIndex = 0;
        let bm64;
        while ((bm64 = B64_CALL_RE.exec(rawLn)) !== null) {
          const gIdx = bm64[2] ? 2 : (bm64[4] ? 4 : 6);
          const b64Lit = bm64[gIdx];
          const relIdx = bm64[0].lastIndexOf(b64Lit);
          const bs = bm64.index + relIdx;
          const be = bs + b64Lit.length;
          const decCall = decodeAsciiB64(b64Lit);
          if (decCall && decCall.trim().length >= 10) {
            const spanTup = bs < be ? (rawOff ? [rawOff[bs][0], rawOff[be - 1][1]] : [lnBase + bs, lnBase + be]) : [0, 0];
            scanUnits.push([decCall, new Array(decCall.length).fill(spanTup), spanTup[0], true]);
          }
        }
        B64_CALL_RE.lastIndex = 0;
      }

      const wStart = Math.max(0, idx - 3);
      const wEnd = Math.min(mCount, idx + 4);
      const winParts = [];
      const winLens = [];
      for (let w = wStart; w < wEnd; w++) {
        winParts.push(Array.from(mergedLines[w][1]).slice(0, 320).join(""));
        const tl = codepointLength(mergedLines[w][1].trim());
        if (tl > 0) winLens.push(tl);
      }
      const winTxt = winParts.join("\n");
      const b64Blk = inB64BlockArr[idx];

      for (let ci = 0; ci < scanUnits.length; ci++) {
        const chunk = scanUnits[ci][0];
        const chunkOff = scanUnits[ci][1];
        const chunkBase = scanUnits[ci][2];
        const fromDecodedPayload = scanUnits[ci][3];
        const [normLn, normOff, wasNorm] = normalizeLineWithOffsets(chunk, chunkOff, chunkBase);
        if (normLn.length < 8) continue;
        const evasionFlag = Boolean(
          wasLc || wasNorm || hadMultilineConcat || fromDecodedPayload ||
          (rawLn.includes("+") && (rawLn.includes('"') || rawLn.includes("'")) && !normLn.includes("+"))
        );

        if ((normLn.includes("BEGIN ") || normLn.includes("ssh-") || normLn.includes("ecdsa-") || normLn.includes("age1")) && PUB_OR_CERT_RE.test(normLn) && !normLn.includes("PRIVATE KEY")) continue;

        const spanOf = (nStart, nEnd) => {
          if (normOff === null) {
            const loC = chunkBase + Math.max(0, nStart);
            const hiC = chunkBase + Math.max(nStart + 1, nEnd);
            return [loC, hiC];
          }
          if (!normOff || normOff.length === 0 || nStart >= normOff.length) return [0, 0];
          const loC = normOff[Math.max(0, nStart)][0];
          const hiC = normOff[Math.min(normOff.length - 1, Math.max(nStart, nEnd - 1))][1];
          return [loC, Math.max(loC + 1, hiC)];
        };

        if (normLn.includes("://") && normLn.includes("@")) {
          URL_USERINFO_RE.lastIndex = 0;
          let um;
          while ((um = URL_USERINFO_RE.exec(normLn)) !== null) {
            const schemeP = um[1];
            const userPart = um[2];
            const passPart = um[3];
            const hostPart = um[4];
            if (passPart.startsWith("$") || passPart.startsWith("{") || passPart.startsWith("<") || passPart.endsWith(">")) continue;
            const isLocHost = Boolean(LOCAL_EXAMPLE_HOST_RE.test(hostPart) && (passPart.toLowerCase() === userPart.toLowerCase() || WEAK_LOCAL_PW_RE.test(passPart)));
            const sig = `${lnNo}::${passPart}`;
            if (!seenSpans.has(sig)) {
              seenSpans.add(sig);
              const pStart = um.index + schemeP.length + 3 + userPart.length + 1;
              const [cs, ce] = spanOf(pStart, pStart + passPart.length);
              candidates.push({
                line: lnNo, start: cs, end: ce,
                key: `url_${schemeP}_${userPart}`,
                value: passPart,
                raw_line: normLn.slice(0, 450),
                window_text: winTxt,
                window_lens: winLens,
                in_b64_block: b64Blk,
                filename,
                is_pem_priv: false,
                is_url_cred: true,
                url_local_host: isLocHost,
                was_normalized: evasionFlag,
                is_unkeyed: false,
                b64_decoded: fromDecodedPayload,
                in_quotes: chunk.includes('"') || chunk.includes("'")
              });
            }
          }
        }

        if (normLn.includes("curl") && normLn.includes(":")) {
          CURL_USER_RE.lastIndex = 0;
          let cm;
          while ((cm = CURL_USER_RE.exec(normLn)) !== null) {
            const cUser = cm[1];
            const cPass = cm[2];
            if (cPass.startsWith("$") || cPass.startsWith("{") || cPass.startsWith("<")) continue;
            const sig = `${lnNo}::${cPass}`;
            if (!seenSpans.has(sig)) {
              seenSpans.add(sig);
              const relP = cm[0].lastIndexOf(cPass);
              const [cs, ce] = spanOf(cm.index + relP, cm.index + relP + cPass.length);
              candidates.push({
                line: lnNo, start: cs, end: ce,
                key: `curl_user_${cUser}`,
                value: cPass,
                raw_line: normLn.slice(0, 450),
                window_text: winTxt,
                window_lens: winLens,
                in_b64_block: b64Blk,
                filename,
                is_pem_priv: false,
                is_url_cred: true,
                url_local_host: false,
                was_normalized: evasionFlag,
                is_unkeyed: false,
                b64_decoded: fromDecodedPayload,
                in_quotes: true
              });
            }
          }
        }

        const normLow = normLn.toLowerCase();
        if (normLow.includes("authorization") || normLow.includes("bearer ") || normLow.includes("basic ") || normLow.includes("ntlm ") || normLow.includes("x-api-key") || normLow.includes("oauth_consumer_key")) {
          AUTH_HEADER_RE.lastIndex = 0;
          let hm;
          while ((hm = AUTH_HEADER_RE.exec(normLn)) !== null) {
            const rawGrp = hm[1] || hm[2] || hm[3] || hm[4];
            const hval = rawGrp.trim();
            const isBasicHdr = hm[0].toLowerCase().includes("basic ");
            const dec = tryDecodeB64Secret(hval);
            const useVal = dec ? dec : hval;
            if (PLACEHOLDER_RE.test(useVal)) continue;
            const sig = `${lnNo}::${useVal}`;
            if (!seenSpans.has(sig)) {
              seenSpans.add(sig);
              const relH = hm[0].lastIndexOf(rawGrp);
              const [cs, ce] = spanOf(hm.index + relH, hm.index + relH + rawGrp.length);
              candidates.push({
                line: lnNo, start: cs, end: ce,
                key: isBasicHdr ? "basic_authorization_header" : "authorization_header",
                value: useVal,
                raw_line: normLn.slice(0, 450),
                window_text: winTxt,
                window_lens: winLens,
                in_b64_block: b64Blk,
                filename,
                is_pem_priv: false,
                is_url_cred: isBasicHdr,
                url_local_host: false,
                was_normalized: evasionFlag || (dec !== null),
                is_unkeyed: false,
                b64_decoded: (dec !== null) || fromDecodedPayload,
                in_quotes: true
              });
            }
          }
        }

        if ((normLn.includes("?") || normLn.includes("&")) && normLn.includes("=")) {
          QUERY_SECRET_RE.lastIndex = 0;
          let qm;
          while ((qm = QUERY_SECRET_RE.exec(normLn)) !== null) {
            const qk = qm[1];
            const qv = qm[2];
            if (PLACEHOLDER_RE.test(qv)) continue;
            const sig = `${lnNo}::${qv}`;
            if (!seenSpans.has(sig)) {
              seenSpans.add(sig);
              const qvStart = qm.index + 1 + qk.length + 1;
              const [cs, ce] = spanOf(qvStart, qvStart + qv.length);
              candidates.push({
                line: lnNo, start: cs, end: ce,
                key: qk,
                value: qv,
                raw_line: normLn.slice(0, 450),
                window_text: winTxt,
                window_lens: winLens,
                in_b64_block: b64Blk,
                filename,
                is_pem_priv: false,
                is_url_cred: false,
                url_local_host: false,
                was_normalized: evasionFlag,
                is_unkeyed: false,
                b64_decoded: fromDecodedPayload,
                in_quotes: false
              });
            }
          }
        }

        const kvMatches = [];
        if (normLn.includes("=") || normLn.includes(":")) {
          QUOTED_KV_RE.lastIndex = 0;
          let qkm;
          while ((qkm = QUOTED_KV_RE.exec(normLn)) !== null) kvMatches.push(qkm);
          KEY_VAL_RE.lastIndex = 0;
          let ukm;
          while ((ukm = KEY_VAL_RE.exec(normLn)) !== null) kvMatches.push(ukm);
        }

        if (normLn.includes(";") && normLn.includes("=")) {
          const parts = normLn.split(";");
          let curPos = 0;
          for (let pi = 0; pi < parts.length; pi++) {
            const part = parts[pi];
            const eqIdx = part.indexOf("=");
            if (eqIdx !== -1) {
              const kP = part.slice(0, eqIdx).trim();
              const vRawSub = part.slice(eqIdx + 1);
              const vLpad = vRawSub.length - vRawSub.replace(/^[ '"]+/, "").length;
              const vP = vRawSub.trim().replace(/^['"]+|['"]+$/g, "");
              if (kP.length >= 2 && kP.length <= 40 && vP.length >= 8 && vP.length <= 256 && !vP.startsWith("data:masked_blob") && /^[A-Za-z_][A-Za-z0-9_ .-]*$/.test(kP)) {
                if (!PLACEHOLDER_RE.test(vP)) {
                  const sig = `${lnNo}::${vP}`;
                  if (!seenSpans.has(sig)) {
                    seenSpans.add(sig);
                    const vsI = curPos + eqIdx + 1 + vLpad;
                    const [cs, ce] = spanOf(vsI, vsI + vP.length);
                    candidates.push({
                      line: lnNo, start: cs, end: ce,
                      key: kP.replace(/ /g, "_"),
                      value: vP,
                      raw_line: normLn.slice(0, 450),
                      window_text: winTxt,
                      window_lens: winLens,
                      in_b64_block: b64Blk,
                      filename,
                      is_pem_priv: false,
                      is_url_cred: false,
                      url_local_host: false,
                      was_normalized: evasionFlag,
                      is_unkeyed: false,
                      b64_decoded: fromDecodedPayload,
                      in_quotes: false
                    });
                  }
                }
              }
            }
            curPos += part.length + 1;
          }
        }

        for (let ki = 0; ki < kvMatches.length; ki++) {
          const km = kvMatches[ki];
          const kname = km[1];
          const quoteCh = km[2];
          const valRaw = km[3];
          let val = valRaw.trim();
          if (val.length < 8 || val.includes("://") || val.startsWith("data:masked_blob")) continue;
          if (!quoteCh && (val.includes("(") || val.includes(")") || val.includes("`") || val.includes("[") || val.includes("]"))) continue;
          if (val.includes("(") && val.includes(")") && !PASSWORD_KEY_RE.test(kname)) continue;
          if (val.length >= 120 && !SECRET_KEY_RE.test(kname) && !STRONG_PREFIX_RE.test(val) && !MEDIUM_PREFIX_RE.test(val)) continue;

          let vOffShift = 0;
          const vlow = val.toLowerCase();
          const isBasicV = vlow.startsWith("basic ");
          if (vlow.startsWith("basic ") || vlow.startsWith("bearer ") || vlow.startsWith("token ") || vlow.startsWith("ntlm ")) {
            const mSp = /^\S+\s+/.exec(val);
            if (mSp) {
              vOffShift = mSp[0].length;
              val = val.slice(vOffShift).trim();
            }
          }
          const dec = tryDecodeB64Secret(val);
          const useVal = dec ? dec : val;
          if (PLACEHOLDER_RE.test(useVal)) continue;
          const hasPref = Boolean(STRONG_PREFIX_RE.test(useVal) || MEDIUM_PREFIX_RE.test(useVal));
          const hasSkey = Boolean(SECRET_KEY_RE.test(kname));
          if ((NONSECRET_KEY_RE.test(kname) || ENUM_KEY_RE.test(kname)) && !hasPref) continue;
          if (useVal === useVal.toUpperCase() && useVal.includes("_") && !hasPref) continue;
          if (!(hasPref || hasSkey || dec !== null || (codepointLength(useVal) >= 20 && shannonEntropy(useVal) >= 3.6))) continue;

          const sig = `${lnNo}::${useVal}`;
          if (!seenSpans.has(sig)) {
            seenSpans.add(sig);
            const g3Rel = km[0].length - valRaw.length - quoteCh.length;
            const ltrimN = valRaw.length - valRaw.replace(/^\s+/, "").length;
            const g3S = km.index + g3Rel + ltrimN + vOffShift;
            const [cs, ce] = spanOf(g3S, g3S + val.length);
            candidates.push({
              line: lnNo, start: cs, end: ce,
              key: kname,
              value: useVal,
              raw_line: normLn.slice(0, 450),
              window_text: winTxt,
              window_lens: winLens,
              in_b64_block: b64Blk,
              filename,
              is_pem_priv: false,
              is_url_cred: isBasicV,
              url_local_host: false,
              was_normalized: evasionFlag || (dec !== null),
              is_unkeyed: false,
              b64_decoded: (dec !== null) || fromDecodedPayload,
              in_quotes: Boolean(quoteCh)
            });
          }
        }

        let chunkNoLongB64 = normLn;
        if (normLn.length >= 120) {
          UNKEYED_LONG_B64_RUN_RE.lastIndex = 0;
          chunkNoLongB64 = normLn.replace(UNKEYED_LONG_B64_RUN_RE, (m) => " ".repeat(m.length));
        }
        BARE_TOKEN_RE.lastIndex = 0;
        let bm;
        while ((bm = BARE_TOKEN_RE.exec(chunkNoLongB64)) !== null) {
          const bval = bm[1];
          if (PLACEHOLDER_RE.test(bval)) continue;
          const sig = `${lnNo}::${bval}`;
          if (!seenSpans.has(sig)) {
            seenSpans.add(sig);
            const [cs, ce] = spanOf(bm.index, bm.index + bval.length);
            candidates.push({
              line: lnNo, start: cs, end: ce,
              key: "",
              value: bval,
              raw_line: normLn.slice(0, 450),
              window_text: winTxt,
              window_lens: winLens,
              in_b64_block: b64Blk,
              filename,
              is_pem_priv: false,
              is_url_cred: false,
              url_local_host: false,
              was_normalized: evasionFlag,
              is_unkeyed: true,
              b64_decoded: fromDecodedPayload,
              in_quotes: false
            });
          }
        }

        if (chunkNoLongB64.length >= 26 && (chunkNoLongB64.includes('"') || chunkNoLongB64.includes("'"))) {
          STANDALONE_B64_QUOTED_RE.lastIndex = 0;
          let qbm;
          while ((qbm = STANDALONE_B64_QUOTED_RE.exec(chunkNoLongB64)) !== null) {
            const qbVal = qbm[2];
            const decQ = tryDecodeB64Secret(qbVal);
            if (decQ && (STRONG_PREFIX_RE.test(decQ) || MEDIUM_PREFIX_RE.test(decQ)) && !PLACEHOLDER_RE.test(decQ)) {
              const sig = `${lnNo}::${decQ}`;
              if (!seenSpans.has(sig)) {
                seenSpans.add(sig);
                const [cs, ce] = spanOf(qbm.index + 1, qbm.index + 1 + qbVal.length);
                candidates.push({
                  line: lnNo, start: cs, end: ce,
                  key: "",
                  value: decQ,
                  raw_line: normLn.slice(0, 450),
                  window_text: winTxt,
                  window_lens: winLens,
                  in_b64_block: b64Blk,
                  filename,
                  is_pem_priv: false,
                  is_url_cred: false,
                  url_local_host: false,
                  was_normalized: true,
                  is_unkeyed: true,
                  b64_decoded: true,
                  in_quotes: true
                });
              }
            }
          }
        }

        if (normLn.includes("://") && normLn.includes("@")) {
          URL_PASSWORDONLY_RE.lastIndex = 0;
          let pm;
          while ((pm = URL_PASSWORDONLY_RE.exec(normLn)) !== null) {
            const pv = pm[1];
            if (/^[$\{<]/.test(pv) || PLACEHOLDER_RE.test(pv)) continue;
            const sig = `${lnNo}::${pv}`;
            if (seenSpans.has(sig)) continue;
            seenSpans.add(sig);
            const pIdx = pm.index + pm[0].indexOf(pv);
            const [pcs, pce] = spanOf(pIdx, pIdx + pv.length);
            candidates.push({
              line: lnNo, start: pcs, end: pce, key: "url_userinfo_password", value: pv,
              raw_line: normLn.slice(0, 450), window_text: winTxt, window_lens: winLens,
              in_b64_block: b64Blk, filename,
              is_pem_priv: false, is_url_cred: true, url_local_host: false,
              was_normalized: true, is_unkeyed: false, b64_decoded: false,
              in_quotes: normLn.includes('"') || normLn.includes("'"),
            });
          }
        }

        for (const spec of [
          [XML_SECRET_TAG_RE, "xml_"],
          [PHP_DEFINE_RE, "php_"],
          [COOKIE_JWT_RE, "cookie_"],
        ]) {
          const [re, prefix] = spec;
          re.lastIndex = 0;
          let mm;
          while ((mm = re.exec(normLn)) !== null) {
            const kk = mm[1], vv = mm[2].trim();
            if (!vv || PLACEHOLDER_RE.test(vv)) continue;
            if (prefix !== "cookie_" && !(SECRET_KEY_RE.test(kk) || PASSWORD_KEY_RE.test(kk))) continue;
            if (vv.length < 8) continue;
            const sig = `${lnNo}::${vv}`;
            if (seenSpans.has(sig)) continue;
            seenSpans.add(sig);
            const vIdx = mm.index + mm[0].indexOf(vv);
            const [vcs, vce] = spanOf(vIdx, vIdx + vv.length);
            candidates.push({
              line: lnNo, start: vcs, end: vce, key: prefix + kk, value: vv,
              raw_line: normLn.slice(0, 450), window_text: winTxt, window_lens: winLens,
              in_b64_block: b64Blk, filename,
              is_pem_priv: false, is_url_cred: false, url_local_host: false,
              was_normalized: true, is_unkeyed: false, b64_decoded: false,
              in_quotes: false,
            });
          }
        }

        B64_CLI_PIPE_RE.lastIndex = 0;
        let mPipe;
        while ((mPipe = B64_CLI_PIPE_RE.exec(normLn)) !== null) {
          const tokPipe = mPipe[1];
          const decPipe = tryDecodeB64Secret(tokPipe);
          if (!decPipe) continue;
          const tail = normLn.slice(mPipe.index + mPipe[0].length);
          const red = B64_CLI_REDIRECT_RE.exec(tail);
          const keyPipe = red ? red[1].replace(/\/+$/, "").split("/").pop() : "";
          const sig = `${lnNo}::${decPipe}`;
          if (seenSpans.has(sig)) continue;
          seenSpans.add(sig);
          const pStart = mPipe.index + mPipe[0].indexOf(tokPipe);
          const [cs, ce] = spanOf(pStart, pStart + tokPipe.length);
          candidates.push({
            line: lnNo, start: cs, end: ce, key: keyPipe, value: decPipe,
            raw_line: normLn.slice(0, 450), window_text: winTxt, window_lens: winLens,
            in_b64_block: b64Blk, filename,
            is_pem_priv: false, is_url_cred: false, url_local_host: false,
            was_normalized: true, is_unkeyed: false, b64_decoded: true, in_quotes: false,
          });
        }

        const stripped = normLn.trim();
        if (stripped.length >= 28 && stripped.length <= 100
 && !stripped.includes(" ") && !stripped.includes("=") && !stripped.includes(":") && !stripped.includes("/")) {
          if (/^[A-Za-z0-9_-]{28,100}$/.test(stripped) && shannonEntropy(stripped) >= 4.25) {
            const sig = `${lnNo}::${stripped}`;
            if (!seenSpans.has(sig)) {
              seenSpans.add(sig);
              const lPadS = normLn.length - normLn.replace(/^\s+/, "").length;
              const [cs, ce] = spanOf(lPadS, lPadS + stripped.length);
              candidates.push({
                line: lnNo, start: cs, end: ce,
                key: "",
                value: stripped,
                raw_line: normLn.slice(0, 450),
                window_text: winTxt,
                window_lens: winLens,
                in_b64_block: b64Blk,
                filename,
                is_pem_priv: false,
                is_url_cred: false,
                url_local_host: false,
                was_normalized: evasionFlag,
                is_unkeyed: true,
                b64_decoded: fromDecodedPayload,
                in_quotes: false
              });
            }
          }
        }
      }
    }

    if (candidates.length > 0) {
      const valCounts = Object.create(null);
      for (let i = 0; i < candidates.length; i++) {
        const v = candidates[i].value;
        valCounts[v] = (valCounts[v] || 0) + 1;
      }
      for (let i = 0; i < candidates.length; i++) {
        candidates[i].doc_repeat_extra = Math.min(5, valCounts[candidates[i].value] - 1);
        const sClamped = Math.max(0, Math.min(nTxt, candidates[i].start | 0));
        candidates[i].start = sClamped;
        candidates[i].end = Math.max(sClamped, Math.min(nTxt, candidates[i].end | 0));
      }
    }

    canonicalizeCandidateKeys(candidates);
    const fixtureSuppressor = this.policyVersion === "v3-dev" ? v3DevFixtureSuppression : configFixtureNotLease;
    const kept = [];
    for (const c of candidates) {
      let status;
      if (suppressCandidate(c)) status = "suppressed_public_config";
      else if (notACredentialValue(c)) status = "suppressed_non_credential";
      else if (fixtureSuppressor(c)) status = "suppressed_fixture";
      else { status = "emitted"; kept.push(c); }
      if (typeof diagnosticSink === "function") {
        // Deliberately omit values, keys, source text, and filenames.
        diagnosticSink({line: Number(c.line || 0), start: Number(c.start || 0), end: Number(c.end || 0), status});
      }
    }
    return kept;
  }

  featurizeCandidate(cand) {
    const val = cand.value || "";
    const key = cand.key || "";
    const rawLine = cand.raw_line || "";
    const win = cand.window_text || "";
    const fn = cand.filename || "";

    const feats = new Float32Array(50);
    const cps = Array.from(val);
    const n = cps.length;
    if (n === 0) return feats;
    const nCap = Math.min(512, n);

    let upper = 0;
    let lower = 0;
    let digits = 0;
    let special = 0;
    let hexC = 0;
    let vowels = 0;
    let maxRep = 1;
    let curRep = 1;
    let seqSteps = 0;
    let clsTrans = 0;
    let dlSwitches = 0;
    let prevCls = -1;
    let prevDl = -1;

    for (let idx = 0; idx < n; idx++) {
      const ch = cps[idx];
      const o = ch.codePointAt(0);
      let cls = 3;
      let dl = -1;
      if (o >= 65 && o <= 90) {
        upper++;
        if (o <= 70) hexC++;
        if (ch === "A" || ch === "E" || ch === "I" || ch === "O" || ch === "U") vowels++;
        cls = 0;
        dl = 1;
      } else if (o >= 97 && o <= 122) {
        lower++;
        if (o <= 102) hexC++;
        if (ch === "a" || ch === "e" || ch === "i" || ch === "o" || ch === "u") vowels++;
        cls = 1;
        dl = 1;
      } else if (o >= 48 && o <= 57) {
        digits++;
        hexC++;
        cls = 2;
        dl = 0;
      } else {
        special++;
      }

      if (idx > 0) {
        const po = cps[idx - 1].codePointAt(0);
        if (ch === cps[idx - 1]) {
          curRep++;
          if (curRep > maxRep) maxRep = curRep;
        } else {
          curRep = 1;
        }
        if (Math.abs(o - po) === 1) seqSteps++;
        if (cls !== prevCls) clsTrans++;
      }
      prevCls = cls;
      if (dl !== -1) {
        if (prevDl !== -1 && dl !== prevDl) dlSwitches++;
        prevDl = dl;
      }
    }

    const ent = shannonEntropy(val);
    const alphaN = upper + lower;
    const clsCnt = (upper ? 1 : 0) + (lower ? 1 : 0) + (digits ? 1 : 0) + (special ? 1 : 0);
    const uniqSet = new Set(cps);
    const uniqR = uniqSet.size / n;

    const strongPref = STRONG_PREFIX_RE.test(val) ? 1.0 : 0.0;
    const medPref = MEDIUM_PREFIX_RE.test(val) ? 1.0 : 0.0;
    const jwtOk = checkJwt(val) ? 1.0 : 0.0;
    const pemPriv = cand.is_pem_priv ? 1.0 : 0.0;
    const kLow = key.toLowerCase();
    const pubCert = (PUB_OR_CERT_RE.test(rawLine) || PUB_OR_CERT_RE.test(win) || kLow.includes("public-key") || kLow.includes("public_key")) ? 1.0 : 0.0;
    const isUuid = UUID_RE.test(val) ? 1.0 : 0.0;

    const ctxCombo = `${key} ${rawLine}`;
    const isHashCtx = HASH_CTX_RE.test(ctxCombo) ? 1.0 : 0.0;
    const isAsset = ASSET_CTX_RE.test(rawLine) ? 1.0 : 0.0;
    const isPlace = (PLACEHOLDER_RE.test(val) || PLACEHOLDER_RE.test(key) || cand.url_local_host) ? 1.0 : 0.0;
    const isUrlC = cand.is_url_cred ? 1.0 : 0.0;
    const wasNorm = cand.was_normalized ? 1.0 : 0.0;
    const isUnkeyed = cand.is_unkeyed ? 1.0 : 0.0;

    const kSec = SECRET_KEY_RE.test(key) ? 1.0 : 0.0;
    const kPwd = PASSWORD_KEY_RE.test(key) ? 1.0 : 0.0;
    const kNonsec = NONSECRET_KEY_RE.test(key) ? 1.0 : 0.0;
    const rlLow = rawLine.toLowerCase();
    const hasAuthHdr = (rlLow.includes("authorization") || rlLow.includes("x-api-key") || rlLow.includes('"auth"') || rlLow.includes("oauth_") || rlLow.includes("bearer ") || rlLow.includes("basic ")) ? 1.0 : 0.0;

    const winLow = win.toLowerCase();
    const fnLow = fn.toLowerCase();
    let fixHits = 0;
    for (let mi = 0; mi < FROZEN_FIXTURE_MARKERS.length; mi++) {
      if (winLow.includes(FROZEN_FIXTURE_MARKERS[mi])) fixHits++;
    }
    const fixHitsCap = Math.min(4, fixHits);

    const fTest = (TEST_FILE_RE.test(fn) || fixHits > 0 || fnLow.includes("docusaurus.config") || winLow.includes("algolia")) ? 1.0 : 0.0;
    const fCrypto = (CRYPTO_VEC_RE.test(fn) || CRYPTO_VEC_RE.test(win)) ? 1.0 : 0.0;
    const fLock = LOCK_MIN_RE.test(fn) ? 1.0 : 0.0;
    const fCfg = (CONFIG_ENV_RE.test(fn) || CONFIG_ENV_RE.test(win)) ? 1.0 : 0.0;

    LONG_HEX_RE.lastIndex = 0;
    const hexMatches = win.match(LONG_HEX_RE) || [];
    const hexPeers = Math.min(6, Math.max(0, hexMatches.length - ((hexC === n && n >= 32) ? 1 : 0)));

    let identLike = 0.0;
    if (val.includes("/") && !val.startsWith("1//0") && pemPriv === 0.0 && strongPref === 0.0 && !val.slice(-2).includes("=")) identLike += 0.5;
    if (val.includes(".") && jwtOk === 0.0 && strongPref === 0.0 && medPref === 0.0) identLike += 0.4;
    if (val.includes("_") && digits === 0 && strongPref === 0.0) identLike += 0.5;
    if (digits === 0 && special === 0 && n >= 8 && n <= 32) identLike += 0.4;
    if (val.includes("(") || val.includes(")")) identLike += 0.6;
    identLike = Math.min(1.0, identLike);

    const testPref = TEST_PREFIX_RE.test(val) ? 1.0 : 0.0;
    const b64Dec = cand.b64_decoded ? 1.0 : 0.0;
    const upperKey = (key.length >= 3 && key === key.toUpperCase() && /[A-Z]/.test(key)) ? 1.0 : 0.0;
    const inQ = cand.in_quotes ? 1.0 : 0.0;
    const humanPw = (kPwd === 1.0 && n >= 8 && n <= 22 && ent < 3.95 && strongPref === 0.0 && hexC < n && isUrlC === 0.0) ? 1.0 : 0.0;

    const inB64Blk = cand.in_b64_block ? 1.0 : 0.0;
    const rawWlens = cand.window_lens || [];
    const wlens = [];
    for (let w = 0; w < rawWlens.length; w++) {
      if (rawWlens[w] >= 45) wlens.push(rawWlens[w]);
    }
    let lnUnif = 0.0;
    if (wlens.length >= 3) {
      let sum = 0;
      for (let w = 0; w < wlens.length; w++) sum += wlens[w];
      const meanL = sum / wlens.length;
      let varSum = 0;
      for (let w = 0; w < wlens.length; w++) varSum += (wlens[w] - meanL) * (wlens[w] - meanL);
      const stdL = Math.sqrt(varSum / wlens.length);
      lnUnif = Math.max(0.0, Math.min(1.0, 1.0 - (stdL / 80.0)));
    }

    const jsonKCls = kSec === 1.0 ? 1.0 : (kNonsec === 1.0 ? -1.0 : 0.0);
    const tokCrc = verifyCrc32Base62Token(val);
    const repCnt = cand.doc_repeat_extra || 0;

    const rawVals = [
      nCap,
      Math.log(1.0 + nCap),
      ent,
      ent / Math.log2(Math.max(2, n)),
      upper / n,
      lower / n,
      digits / n,
      special / n,
      hexC / n,
      (n >= 16 && hexC === n) ? 1.0 : 0.0,
      clsCnt,
      uniqR,
      maxRep / n,
      seqSteps / Math.max(1, n - 1),
      clsTrans / Math.max(1, n - 1),
      vowels / Math.max(1, alphaN),
      strongPref,
      medPref,
      jwtOk,
      pemPriv,
      pubCert,
      isUuid,
      isHashCtx,
      isAsset,
      isPlace,
      isUrlC,
      wasNorm,
      isUnkeyed,
      kSec,
      kPwd,
      kNonsec,
      hasAuthHdr,
      fTest,
      fCrypto,
      fLock,
      fCfg,
      hexPeers,
      identLike,
      dlSwitches / Math.max(1, n - 1),
      testPref,
      b64Dec,
      upperKey,
      inQ,
      humanPw,
      inB64Blk,
      lnUnif,
      jsonKCls,
      tokCrc,
      repCnt,
      fixHitsCap
    ];

    for (let k = 0; k < 50; k++) feats[k] = Math.fround(rawVals[k]);
    return feats;
  }

  redactValue(val) {
    if (!val) return "";
    if (val.includes("PRIVATE KEY-----")) return "-----BEGIN [REDACTED PRIVATE KEY]-----";
    if (val.length <= 8) return val.slice(0, 2) + "***";
    return `${val.slice(0, 4)}...${val.slice(-2)} (len=${val.length})`;
  }

  extractReasonCodes(feats) {
    const reasons = [];
    if (feats[19] === 1.0) reasons.push("PEM_PRIVATE_KEY_HEADER");
    if (feats[16] === 1.0 || feats[17] === 1.0) reasons.push("PROVIDER_TOKEN_SIGNATURE");
    if (feats[47] === 1.0) reasons.push("VALID_TOKEN_CRC32_CHECKSUM");
    if (feats[18] === 1.0) reasons.push("STRUCTURED_JWT_TOKEN");
    if (feats[25] === 1.0) reasons.push("URL_OR_BASIC_AUTH_CREDENTIAL");
    if (feats[26] === 1.0) reasons.push("NORMALIZED_OBFUSCATION_OR_CONCAT");
    if (feats[28] === 1.0 || feats[31] === 1.0) reasons.push("SENSITIVE_ASSIGNMENT_CONTEXT");
    if (feats[32] === 1.0 || feats[48] >= 1.0 || feats[49] >= 1.0) reasons.push("FIXTURE_OR_TEMPLATE_CONTEXT_DOWNGRADE");
    if (reasons.length === 0 && feats[2] >= 3.8) reasons.push("HIGH_SHANNON_ENTROPY_VALUE");
    return reasons.slice(0, 4);
  }
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    SecretsPreprocessor,
    FEATURE_NAMES,
    normalizeLineEvasions,
    normalizeLineWithOffsets,
    maskNonSecretBlobs,
    verifyCrc32Base62Token
  };
}

export { SecretsPreprocessor, FEATURE_NAMES };
