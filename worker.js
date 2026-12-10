/**
 * Biz Partners Tax Refund Backend Worker (Cloudflare Workers)
 *
 * Endpoints
 *  - GET  /api/health
 *  - POST /api/hometax/auth   : 홈택스 간편인증 요청 (Tilko v2.0 SimpleAuthRequest)
 *  - POST /api/hometax/check  : 인증확인 + 사업장목록 + 최근 5년 세액/매출/매입 + 예상환급 산출
 *  - POST /api/comwel/auth    : 고용·산재토탈서비스 간편인증 요청 (2단계)
 *  - POST /api/comwel/check   : 인증확인 + 상시근로자/보수총액 조회 (2단계)
 *
 * Tilko request rules (re-verified 2026-12-08 against api.tilko.net error codes)
 *  - ⚠ 2026-12-08 정정: 홈택스 간편인증은 **v1.0 계열이 정본**이다.
 *    틸코 공식 샘플(Tilkoblet/C# UnitTest/kr/go/hometax/*_간편인증용.cs)과
 *    tilko.net API STATUS 목록 모두
 *      /api/v1.0/hometaxsimpleauth/simpleauthrequest   (간편인증 요청)
 *      /api/v1.0/hometaxsimpleauth/logincheck          (완료여부 확인)
 *      /api/v1.0/hometaxsimpleauth/mybusinessregistrations2 (내 사업자등록정보)
 *      /api/v1.0/hometaxsimpleauth/{uternaat32,uternaaz110/...,uteetbda01/...,utecrcb01x}
 *    를 한 가족으로 묶는다. v2.0 세션 토큰을 v1.0 데이터 API 에 넣으면
 *    "간편인증 로그인 요청이 실패했습니다. ()" —사유가 비어 있는 오류— 가 돌아온다.
 *    (v2.0 으로 발급한 토큰은 v2.0 LoginCheck/MyBusinessRegistrations2/UTERNAAT32 에서만 통한다.)
 *  - v1.0 은 인증 필드를 최상위 평면으로 받는다. v2.0 LoginCheck 만 "Auth" 로 감싼다.
 *  - Every v1.0 data endpoint needs `BusinessNumber` (사업자등록번호) **AES 암호화**.
 *          Missing it => "값은 null일 수 없습니다. 매개 변수 이름: s"; plain text =>
 *          "Base-64 문자 배열 또는 문자열의 길이가 잘못되었습니다."
 *  - UTERNAAT32 needs `Year` (귀속연도), and is STRICT (an unknown parameter => 8801026).
 *  - UTEETBDA01/MaeChul·MaeIb take `Year` (optional; StartDate/EndDate => 8801026).
 *  - UTECRCB013/005 (현금영수증) take NO date params (StartDate/EndDate => 8801026).
 *  - UTERNAAZ110/{JongHabSoDeugSe,BuGaGaChiSe}/NapBu and UTERNAAZ111/WonCheonSe/NapBu
 *          accept Year/Quarter/dates or none at all — BusinessNumber is the only required one.
 *          (UTERNAAZ110/WonCheonSe/NapBu does not exist: 404.)
 *  - logincheck / mybusinessregistrations2 / mybizinfo 는 **미승인 세션이면 HTTP 500**
 *    ("An error has occurred.") 만 돌려주고 사유를 주지 않는다. 승인 전에는 이 500 과
 *    '아직 승인 안 됨' 을 구분할 수 없으므로, check 는 이들을 "확인 불가"로 보고
 *    사업자번호가 필요 없는 첫 데이터 호출(신고도움)로 인증 여부를 최종 확인한다.
 *  - ATESFZAA001R04/MyeongSeSeo/List is not exposed on this plan (404) — optional job.
 *
 *  ⚠ 2026-12-09 정정 — 고용·산재토탈은 **v2.0 계열이 정본**이고, 데이터 API는 `Auth` 객체로 감싼다.
 *    (tilko.net/Help/Api 문서 실측: /api/v2.0/KcomwelSimpleAuth/SimpleAuthRequest,
 *     /LoginCheck, /SelectGeunrojaGyIryeok, /SelectBosuJeopsuList)
 *    - SimpleAuthRequest 만 평면 필드, 나머지는 {"Auth": {...}}.
 *    - 필수: IdentityNumber·PrivateAuthType·UserName·UserCellphoneNumber
 *            + UserGroupFlag(사업장1/개인2/사무대행3/의료기관4)
 *            + IndividualFlag(대표자1 등)
 *            + SelectBosuJeopsuList 는 BoheomYear(YYYY) 추가 필수.
 *    - 이 필수값이 빠지면 7701002(필수 입력 속성 값이 누락되었습니다) /
 *      8801026(예기치 않은 오류) 가 돌아온다. v1.0 평면 호출 + Year 파라미터가
 *      그 원인이었다.
 *    - 문서는 Auth 객체의 모든 문자열 필드(Token·CxId·TxId·ReqTxId·플래그 포함)를
 *      [암호화]로 표기한다. 평문으로 보내면 LoginCheck 가 사유 없이
 *      HTTP 500 "An error has occurred." 만 돌려주고 포인트도 차감되지 않는다
 *      (2026-12-09 17:32 틸코 포인트 로그: 고용산재 인증요청 100P만 있고 로그인 체크 0건).
 *      → Auth 객체·데이터 필드를 전부 AES 암호화해서 보낸다.
 *
 *  ✅ 2026-12-10 실측 확정 (api.tilko.net 직접 프로브, work/tilko/probe8.py·probe9.py)
 *    - SelectGeunrojaGyIryeok / SelectBosuJeopsuList 의 최상위 `BusinessNumber` 는
 *      **AES 암호문**이어야 한다(문서 표기: "암호화 후 BASE64 인코딩").
 *        · 평문 "2141094969"        → HTTP 500 "An error has occurred."  (포인트 차감 없음)
 *        · AES 암호문                → HTTP 200, 정상 응답 경로(과금 없음)
 *      평문 때문에 12-10 12:13 사용자 실테스트의 두 데이터 호출이 모두 실패했다(포인트 로그에
 *      SelectGeunrojaGyIryeok/SelectBosuJeopsuList 차감 0건, 500 만 발생).
 *    - `UserGroupFlag`·`IndividualFlag`·`BoheomFg`·`GyStatusCd`·`BoheomYear` 는 평문이 정상.
 *      (평문으로 보내도 500 이 나지 않는 것을 확인)
 *
 *  ✅ 2026-12-10.7 실측 확정 (api.tilko.net 직접 프로브, work/tilko/probe10.py — 가짜 토큰)
 *    - 두 데이터 API 는 최상위 `GwanriNo` 필드를 **생략하면 안 된다**. 생략하면 틸코 C# 백엔드가
 *      널 참조로 죽어 `ErrorCode 7701001` "일시적인 장애가 발생하였습니다" + ErrorLog
 *      "개체 참조가 개체의 인스턴스로 설정되지 않았습니다" 를 돌려준다(과금 없음).
 *        · GwanriNo 생략                        → 7701001  (12:13 실테스트 데이터 호출 전부 이 상태)
 *        · GwanriNo "" (평문, 빈 문자열)         → 8801009 / OACX_TOKEN_ERROR (규격 통과)
 *        · GwanriNo 더미값 평문·암호문 둘 다      → 8801009 (암호화는 불필요)
 *    - SelectGeunrojaGyIryeok 은 `GeunrojaNm` 도 함께 보낸다(빈 문자열 허용). 둘 중 GwanriNo 가 핵심.
 *    - `GeunrojaRgNo`(주민번호)는 아예 보내지 않는다 — 암호화 대상 필드라 빈 문자열도 9910017.
 *    - 파라미터 검증을 통과한 호출은 토큰 검증에서 실패해도 100P 가 차감된다(16:23 프로브로 확인).
 *      토큰 검증만 보려는 프로브도 포인트를 쓴다.
 *
 *  ⚠ 2026-12-10 폴링 판정 보강
 *    - 간편인증 앱에서 승인하기 전에는 LoginCheck 가 `토큰 검증 실패`(OACX_TOKEN_ERROR)를 돌려준다.
 *      이걸 곧바로 `expired`로 분류하면 첫 폴링(12초)에서 "인증이 안 됐다"로 멈춘다.
 *      → 인증 요청 시각(authAt)을 받아 3분(COMWEL_TOKEN_GRACE_MS) 안의 토큰 오류는 `pending`으로 본다.
 *      → 명백한 거절·만료 문구(AUTH_REJECT_RE)는 그대로 사유를 보여 준다.
 *
 *  ⚠ 2026-12-10.5 승인대기 UX 보강 (12:31 실테스트 — LoginCheck 3회 후 중단)
 *    - 폰 승인 직후 '승인 완료' 버튼을 누르면 공단 반영 시차(2~5초)로 pending 이 오고,
 *      프론트가 그대로 멈춰 "아직 승인이 확인되지 않았습니다"에 갇히는 문제.
 *      → 확인 응답이 pending 이면 4초 간격 3회 더 확인한 뒤에만 안내하고, 자동 확인은 계속된다.
 *      → 자동 확인은 인증 알림 후 6초 뒤 첫 시도, 이후 8초 간격 최대 8회(20P×8 = 최대 160P).
 *
 *  Runtime rules (2026-12-07/08 live runs, tilko.net point log):
 *  - Cloudflare Workers 는 한 요청에 동시 연결 6개까지만 연다. 17개를 Promise.all 로
 *    쏘면 대부분이 틸코에 닿기 전에 죽는다(12-07 실행: 18건 중 8건만 도달).
 *    → 동시 3개 배치 + 일시 오류 1회 재시도.
 *  - 실패 호출도 과금되는 경로가 있어(로그에 50P 차감 확인), 인증 오류가 반복되면
 *    남은 호출을 중단한다.
 *  - 실패는 더 이상 "모두 실패"로 뭉개지 않고 data.diagnostics 로 그대로 내려준다.
 *
 * Required Worker Secret
 *  - TILKO_API_KEY : Tilko API Key
 */

const TILKO_BASE = "https://api.tilko.net";
const YEARS_BACK = 5;
const WORKER_VERSION = "2026-12-10.7-biz";

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    }
  });
}

/* ------------------------------------------------------------------ */
/* crypto helpers (Tilko: AES-128-CBC / IV 0x00*16, RSA PKCS#1 v1.5)  */
/* ------------------------------------------------------------------ */

function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function parseDerLength(bytes, offset) {
  let len = bytes[offset];
  if (len < 0x80) return { len, next: offset + 1 };
  const numBytes = len & 0x7f;
  len = 0;
  for (let i = 0; i < numBytes; i++) len = (len << 8) | bytes[offset + 1 + i];
  return { len, next: offset + 1 + numBytes };
}

function extractRsaPublicKey(spkiB64) {
  const der = b64ToBytes(spkiB64);
  function readModExp(buf, start) {
    if (buf[start] !== 0x30) return null;
    const seq = parseDerLength(buf, start + 1);
    let p = seq.next;
    if (buf[p] === 0x02) {
      const mLen = parseDerLength(buf, p + 1);
      const nBytes = buf.slice(mLen.next, mLen.next + mLen.len);
      p = mLen.next + mLen.len;
      if (buf[p] === 0x02) {
        const eLen = parseDerLength(buf, p + 1);
        const eBytes = buf.slice(eLen.next, eLen.next + eLen.len);
        return { nBytes, eBytes };
      }
    }
    return null;
  }

  let direct = readModExp(der, 0);
  if (!direct) {
    for (let i = 0; i < der.length - 4; i++) {
      if (der[i] === 0x03) {
        const bLen = parseDerLength(der, i + 1);
        if (der[bLen.next] === 0x00 && der[bLen.next + 1] === 0x30) {
          direct = readModExp(der, bLen.next + 1);
          if (direct) break;
        }
      }
    }
  }
  if (!direct) throw new Error("Failed to parse RSA public key");

  const toBigInt = (arr) => {
    let hex = "";
    for (const b of arr) hex += b.toString(16).padStart(2, "0");
    return BigInt("0x" + (hex || "0"));
  };
  const keySize = direct.nBytes[0] === 0 ? direct.nBytes.length - 1 : direct.nBytes.length;
  return { n: toBigInt(direct.nBytes), e: toBigInt(direct.eBytes), k: keySize };
}

function modPow(base, exp, mod) {
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}

function rsaEncryptPkcs1v15(dataBytes, spkiB64) {
  const { n, e, k } = extractRsaPublicKey(spkiB64);
  if (dataBytes.length > k - 11) throw new Error("Data too long for RSA block");
  const psLen = k - dataBytes.length - 3;
  const ps = new Uint8Array(psLen);
  crypto.getRandomValues(ps);
  for (let i = 0; i < psLen; i++) while (ps[i] === 0) ps[i] = crypto.getRandomValues(new Uint8Array(1))[0];
  const em = new Uint8Array(k);
  em[0] = 0x00;
  em[1] = 0x02;
  em.set(ps, 2);
  em[2 + psLen] = 0x00;
  em.set(dataBytes, 3 + psLen);

  let hex = "";
  for (const b of em) hex += b.toString(16).padStart(2, "0");
  const c = modPow(BigInt("0x" + hex), e, n);
  const cHex = c.toString(16).padStart(k * 2, "0");
  const out = new Uint8Array(k);
  for (let i = 0; i < k; i++) out[i] = parseInt(cHex.slice(i * 2, i * 2 + 2), 16);
  return bytesToB64(out);
}

async function aesEncrypt(plainText, aesKeyBytes) {
  const iv = new Uint8Array(16);
  const key = await crypto.subtle.importKey("raw", aesKeyBytes, { name: "AES-CBC" }, false, ["encrypt"]);
  const encoded = new TextEncoder().encode(plainText || "");
  const cipher = await crypto.subtle.encrypt({ name: "AES-CBC", iv }, key, encoded);
  return bytesToB64(new Uint8Array(cipher));
}

async function getTilkoPublicKey(apiKey) {
  const res = await fetch(`${TILKO_BASE}/api/Auth/GetPublicKey?APIkey=${encodeURIComponent(apiKey)}`);
  const data = await res.json();
  if (data.Status !== "OK" || !data.PublicKey) throw new Error(data.Message || "Tilko PublicKey lookup failed");
  return data.PublicKey;
}

async function encryptFields(obj, aesKey) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined && v !== null && v !== "") out[k] = await aesEncrypt(String(v), aesKey);
  }
  return out;
}

async function callTilko(apiKey, path, payloadBuilder) {
  const pubKey = await getTilkoPublicKey(apiKey);
  const aesKey = crypto.getRandomValues(new Uint8Array(16));
  const encKey = rsaEncryptPkcs1v15(aesKey, pubKey);
  const payload = await payloadBuilder(aesKey);

  const res = await fetch(`${TILKO_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "API-KEY": apiKey, "ENC-KEY": encKey },
    body: JSON.stringify(payload)
  });
  const text = await res.text();
  try {
    return { ...JSON.parse(text), _http: res.status };
  } catch {
    return { Status: "ERROR", Message: `HTTP ${res.status}`, _http: res.status, _raw: text.slice(0, 200) };
  }
}

/* ------------------------------------------------------------------ */
/* Tilko session: 공개키 RSA 작업과 AES 키를 요청당 1회만 준비해 재사용        */
/* ------------------------------------------------------------------ */

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let _pubKeyCache = { key: null, at: 0 };

async function getPublicKeyCached(apiKey) {
  const now = Date.now();
  if (_pubKeyCache.key && _pubKeyCache.apiKey === apiKey && now - _pubKeyCache.at < 10 * 60 * 1000) {
    return _pubKeyCache.key;
  }
  const key = await getTilkoPublicKey(apiKey);
  _pubKeyCache = { key, apiKey, at: now };
  return key;
}

/** 요청 1건용 세션: RSA 공개키 1회 조회, AES 키 1개, ENC-KEY 1회 생성, 암호문 캐시 */
async function createTilkoSession(apiKey) {
  const pubKey = await getPublicKeyCached(apiKey);
  const aesKey = crypto.getRandomValues(new Uint8Array(16));
  const encKey = rsaEncryptPkcs1v15(aesKey, pubKey);
  const cache = new Map();
  const encOne = async (value) => {
    const s = String(value);
    if (cache.has(s)) return cache.get(s);
    const v = await aesEncrypt(s, aesKey);
    cache.set(s, v);
    return v;
  };
  const encAll = async (obj) => {
    const out = {};
    if (!obj) return out;
    for (const [k, v] of Object.entries(obj)) {
      if (v !== undefined && v !== null && v !== "") out[k] = await encOne(v);
    }
    return out;
  };
  return { apiKey, encKey, encOne, encAll };
}

async function sendTilko(session, path, payload) {
  const res = await fetch(`${TILKO_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "API-KEY": session.apiKey, "ENC-KEY": session.encKey },
    body: JSON.stringify(payload)
  });
  const text = await res.text();
  try {
    return { ...JSON.parse(text), _http: res.status, _path: path };
  } catch {
    return { Status: "ERROR", Message: `HTTP ${res.status}`, _http: res.status, _path: path, _raw: text.slice(0, 200) };
  }
}

/** 인증 응답에서 Token/CxId/TxId/ReqTxId 를 대소문자 무관하게 꺼낸다 */
function normalizeAuth(node, depth = 0) {
  if (!node || typeof node !== "object" || depth > 3) return null;
  const lower = {};
  for (const [k, v] of Object.entries(node)) lower[k.toLowerCase()] = v;
  const pick = (...names) => {
    for (const n of names) {
      const v = lower[n.toLowerCase()];
      if (typeof v === "string" && v) return v;
    }
    return null;
  };
  const token = pick("Token", "authToken");
  if (token) {
    return {
      Token: token,
      CxId: pick("CxId"),
      TxId: pick("TxId"),
      ReqTxId: pick("ReqTxId"),
      PrivateAuthType: pick("PrivateAuthType"),
      AuthUrl: pick("AuthUrl", "Url"),
      raw: undefined
    };
  }
  for (const v of Object.values(node)) {
    const found = normalizeAuth(v, depth + 1);
    if (found) return found;
  }
  return null;
}

/** 홈택스 응답 하나를 ok / pending(미승인·미인증) / error / unknown 으로 분류 */
function classifyAuthRes(res) {
  if (!res) return "unknown";
  const msg = String(res.TargetMessage || res.Message || "");
  if (res.Status === "OK") {
    if (res.Result === false || res.Result === "false") return "pending";
    return "ok";
  }
  if (/인증이 완료되지|인증을 진행할 수 없습니다|로그인 요청이 실패|토큰 검증 실패|세션이 만료|인증을 완료/.test(msg)) return "pending";
  if (res.Status === "Error" && res._http === 200) return "error";
  return "unknown";
}

const digits = (v) => String(v || "").replace(/[^0-9]/g, "");

/** 개인 인증 필드 (v1.0 은 최상위 평면, v2.0 LoginCheck 는 Auth 객체 안) */
async function authPayload(body, aesKey) {
  return {
    CxId: body.cxId,
    PrivateAuthType: String(body.authType ?? "0"),
    ReqTxId: body.reqTxId,
    Token: body.token,
    TxId: body.txId,
    ...(await encryptFields(
      {
        UserName: body.userName,
        BirthDate: digits(body.birthDate),
        UserCellphoneNumber: digits(body.phone)
      },
      aesKey
    ))
  };
}

/** 세션을 재사용하는 v1.0 평면 payload (인증 필드 + 추가 평문/암호화 필드) */
async function flatAuthPayload(session, body, extraPlain, extraEnc) {
  return {
    CxId: body.cxId,
    PrivateAuthType: String(body.authType ?? "0"),
    ReqTxId: body.reqTxId,
    Token: body.token,
    TxId: body.txId,
    ...(await session.encAll({
      UserName: body.userName,
      BirthDate: digits(body.birthDate),
      UserCellphoneNumber: digits(body.phone)
    })),
    ...(extraPlain || {}),
    ...(await session.encAll(extraEnc))
  };
}

/* ------------------------------------------------------------------ */
/* response normalisation helpers                                      */
/* ------------------------------------------------------------------ */

const toNum = (v) => {
  if (typeof v === "number") return v;
  if (typeof v !== "string") return null;
  const cleaned = v.replace(/[^0-9.-]/g, "");
  if (!cleaned || cleaned === "-" || cleaned === ".") return null;
  const n = Number(cleaned);
  return Number.isFinite(n) ? n : null;
};

/** 트리 어디에 있든 첫 배열(사업장/세금계산서 목록 등)을 찾는다 */
function findArray(node, depth = 0) {
  if (!node || depth > 5) return null;
  if (Array.isArray(node)) return node.filter((x) => x && typeof x === "object");
  if (typeof node !== "object") return null;
  const preferred = ["Result", "ResultData", "ResultList", "List", "list", "Data", "data", "Rows", "rows"];
  for (const k of preferred) {
    if (node[k]) {
      const found = findArray(node[k], depth + 1);
      if (found && found.length) return found;
    }
  }
  for (const [k, v] of Object.entries(node)) {
    if (Array.isArray(v) && v.length && typeof v[0] === "object") return v;
  }
  for (const v of Object.values(node)) {
    const found = findArray(v, depth + 1);
    if (found && found.length) return found;
  }
  return null;
}

/** 배열 안에서 금액으로 보이는 필드를 합산 */
function sumAmount(rows, keys) {
  if (!Array.isArray(rows) || !rows.length) return 0;
  const lowered = (s) => s.toLowerCase();
  const want = keys.map(lowered);
  let keyFound = null;
  for (const wantKey of want) {
    for (const row of rows) {
      for (const k of Object.keys(row)) {
        if (lowered(k) === wantKey) {
          keyFound = k;
          break;
        }
      }
      if (keyFound) break;
    }
    if (keyFound) break;
  }
  if (!keyFound) {
    // fallback: name contains amount-ish token
    const rx = /(total|sum|amt|amount|price|gonggeub|hapgye|value)/i;
    outer: for (const row of rows) {
      for (const k of Object.keys(row)) {
        if (rx.test(k) && toNum(row[k]) !== null && toNum(row[k]) !== 0) {
          keyFound = k;
          break outer;
        }
      }
    }
  }
  if (!keyFound) return 0;
  return rows.reduce((acc, row) => acc + (toNum(row[keyFound]) || 0), 0);
}

function hasPdf(node, depth = 0) {
  if (!node || depth > 6) return false;
  if (typeof node === "string") return false;
  if (typeof node !== "object") return false;
  for (const [k, v] of Object.entries(node)) {
    if (/^(BinaryData|PdfData|resultBase64Pdf|ResultBase64Pdf|Pdf)$/i.test(k) && typeof v === "string" && v.length > 500) return true;
    if (hasPdf(v, depth + 1)) return true;
  }
  return false;
}

/** 행(row)에서 키 대소문자·표기 차이를 무시하고 첫 값을 꺼낸다 */
function pickCI(row, names) {
  if (!row || typeof row !== "object") return null;
  const map = {};
  for (const [k, v] of Object.entries(row)) map[String(k).toLowerCase()] = v;
  for (const n of names) {
    const v = map[String(n).toLowerCase()];
    if (v === undefined || v === null) continue;
    if (typeof v === "object") continue;
    const s = String(v).trim();
    if (s) return s;
  }
  return null;
}

/** 값이 {Code, Name} 처럼 객체로 와도 사람이 읽는 문자열로 만든다 (txprStatNm 등) */
function textOf(v) {
  if (v === undefined || v === null) return null;
  if (typeof v === "string" || typeof v === "number") {
    const s = String(v).trim();
    return s || null;
  }
  if (typeof v === "object") {
    for (const k of ["Name", "name", "NM", "nm", "Value", "value", "Text", "text", "Code", "code", "Cd", "cd"]) {
      const s = textOf(v[k]);
      if (s) return s;
    }
  }
  return null;
}

/** 날짜 문자열(2021-03-31 / 20210331 / 2021.03.31)을 YYYY-MM-DD 로 */
function dateText(v) {
  const s = textOf(v);
  if (!s) return null;
  const m = s.match(/(\d{4})\s*[-.\/]?\s*(\d{2})\s*[-.\/]?\s*(\d{2})/);
  return m ? `${m[1]}-${m[2]}-${m[3]}` : null;
}

const BIZ_STATUS_KEYS = ["txprStatNm", "txprStat", "txprStatCd", "statusValue", "status", "bmanStatNm", "사업자상태", "사업상태"];
const BIZ_CLOSE_DATE_KEYS = ["clsDt", "clsbzDt", "clsbzDtlDt", "clsDate", "clsDe", "endDt", "bizEndDt", "closeDt", "폐업일자", "폐업일"];
const BIZ_OPEN_DATE_KEYS = ["txprDscmDt", "txprDscmDe", "bmanRgtDt", "openDt", "개업일자", "등록일자"];

function firstByKey(b, names, parse) {
  const lower = {};
  for (const k of Object.keys(b || {})) lower[k.toLowerCase()] = k;
  for (const n of names) {
    const real = lower[String(n).toLowerCase()];
    if (!real) continue;
    const val = parse(b[real]);
    if (val) return val;
  }
  return null;
}

function firstByPattern(b, re, parse) {
  for (const [k, v] of Object.entries(b || {})) {
    if (!re.test(k)) continue;
    const val = parse(v);
    if (val) return val;
  }
  return null;
}

/**
 * 사업자 상태(계속/휴업/폐업)·폐업일·개업일 추출.
 * 2026-12-09: txprStatNm 은 문자열이 아니라 {Code, Name} 객체로 오고, pickCI 가 객체를
 * 걸러내 상태가 늘 비어 있었다. 폐업 사업장도 경정청구 대상이라 시트에 상태를 남긴다.
 */
function bizStatusFields(b) {
  const empty = { bizStatus: null, bizStatusCode: null, bizStatusRaw: null, bizStatusDetail: null, bizClosed: null, bizClosedDate: null, openDate: null };
  if (!b || typeof b !== "object") return empty;

  let status = null;
  let statusKey = null;
  const lower = {};
  for (const k of Object.keys(b)) lower[k.toLowerCase()] = k;
  for (const n of BIZ_STATUS_KEYS) {
    const real = lower[n.toLowerCase()];
    if (!real) continue;
    const s = textOf(b[real]);
    if (!s) continue;
    status = s;
    statusKey = real;
    break;
  }
  // 키 이름이 예상과 달라도 값에 계속/휴업/폐업이 들어 있으면 상태로 본다.
  if (!status) {
    for (const [k, v] of Object.entries(b)) {
      const s = textOf(v);
      if (s && s.length <= 20 && /(계속사업자|휴업자?|폐업자?)/.test(s)) {
        status = s;
        statusKey = k;
        break;
      }
    }
  }

  const rawVal = statusKey ? b[statusKey] : null;
  const codeVal = rawVal && typeof rawVal === "object"
    ? textOf({ Code: rawVal.Code ?? rawVal.code ?? rawVal.Cd ?? rawVal.cd })
    : null;
  const closed = status ? /폐업/.test(status) : null;
  const closedDate = closed
    ? (firstByKey(b, BIZ_CLOSE_DATE_KEYS, dateText) || firstByPattern(b, /(cls|close|clsbz|enddt|endde)/i, dateText))
    : null;
  const openDate = firstByKey(b, BIZ_OPEN_DATE_KEYS, dateText) || firstByPattern(b, /(dscmdt|dscmde|opendt)/i, dateText);

  // 필드 이름이 예상 밖이어도(예: cfbDt) 상태·폐업과 관련된 값을 원문으로 남겨 둔다.
  const parts = [];
  for (const [k, v] of Object.entries(b)) {
    if (!/(stat|cls|close|end|dscm|cfb|open|rgt)/i.test(k)) continue;
    const s = textOf(v);
    if (!s || s.length > 40) continue;
    parts.push(k + "=" + s);
  }

  return {
    bizStatus: status || null,
    bizStatusCode: codeVal || null,
    bizStatusRaw: rawVal && typeof rawVal === "object" ? JSON.stringify(rawVal).slice(0, 200) : (rawVal ? String(rawVal).slice(0, 200) : null),
    bizStatusDetail: parts.join(" / ").slice(0, 300) || null,
    bizClosed: closed,
    bizClosedDate: closedDate || null,
    openDate: openDate || null
  };
}

/**
 * 사업장(내 사업자등록정보) 응답 정리.
 * 2026-12-09: v1.0 응답은 v2.0 문서 표기(txprNm 등)와 키 이름/대소문자가 달라
 * 기존 매핑이 전부 걸러져 목록이 0건으로 보였다("(등록된 사업장 없음)"의 원인).
 * 별칭 + 대소문자 무시 + 최후의 일반 키 추정으로 견디게 한다.
 */
function summarizeBiz(bizRes) {
  const list = findArray(bizRes) || [];
  const mapped = list
    .map((b) => {
      let bizName = pickCI(b, ["txprNm", "txprnm", "fnm", "sgngNm", "snm", "bizName", "상호", "상호명", "법인명", "사업장명"]);
      let bizNo = pickCI(b, ["txprDscmNoEncCntn", "txprDscmNo", "txprNo", "tin", "bizNo", "사업자등록번호", "사업자번호"]);
      // 예상 밖 필드명이면 값 모양으로 이름/번호를 한 번 더 찾는다.
      if (!bizName || !bizNo) {
        for (const [k, v] of Object.entries(b)) {
          if (typeof v !== "string" || !v.trim()) continue;
          if (!bizNo && digits(v).length === 10 && /(no|num|번호)/i.test(k)) bizNo = v;
          if (!bizName && /(nm$|name|상호|법인명)/i.test(k) && v.trim().length < 60) bizName = v;
        }
      }
      if (bizNo) bizNo = digits(bizNo) || bizNo;
      const st = bizStatusFields(b);
      return {
        bizName: bizName || null,
        bizNo: bizNo || null,
        owner: pickCI(b, ["rprsTxprNm", "대표자명", "대표자"]),
        bizType: pickCI(b, ["bmanClNm", "업태", "업종"]),
        status: st.bizStatus || pickCI(b, ["statusValue"]),
        ...st,
        addr: pickCI(b, ["roadAdr", "ldAdr", "roadBscAdr", "주소", "사업장주소"])
      };
    })
    .filter((b) => b.bizName || b.bizNo);

  const primary = mapped[0] || {};
  return {
    bizName: primary.bizName || null,
    bizNo: primary.bizNo || null,
    bizType: primary.bizType || null,
    addr: primary.addr || null,
    bizStatus: primary.bizStatus || null,
    bizStatusCode: primary.bizStatusCode || null,
    bizStatusDetail: primary.bizStatusDetail || null,
    bizClosed: primary.bizClosed ?? null,
    bizClosedDate: primary.bizClosedDate || null,
    openDate: primary.openDate || null,
    bizCount: mapped.length,
    rawCount: list.length,
    allBiz: mapped
  };
}

/** 홈택스 목록이 비었을 때: 사용자가 입력한 사업자번호를 그대로 사업장으로 쓴다 */
function bizSummaryFromInput(bizNo, rawCount = 0) {
  const d = digits(bizNo);
  return {
    bizName: null,
    bizNo: d || null,
    bizType: null,
    addr: null,
    bizStatus: null,
    bizClosed: null,
    bizClosedDate: null,
    // 홈택스 사업장 목록은 현재 사업장만 나온다. 폐업 사업장 번호를 직접 넣은 경우가 대부분이라
    // "폐업"으로 단정하지 않고 미확인으로 남긴 뒤 시트에서 담당자가 확인한다.
    bizStatusNote: "홈택스 사업장 목록에 없음(폐업 사업장은 목록에 나오지 않음) · 사업자 상태 미확인",
    bizCount: 0,
    rawCount,
    allBiz: [],
    source: "input"
  };
}

/* ------------------------------------------------------------------ */
/* 홈택스 수집                                                          */
/* ------------------------------------------------------------------ */

function emptyYear(n) {
  return { year: n, sales: 0, purchases: 0, salesCount: 0, purchaseCount: 0, cashSales: 0, cashPurchase: 0 };
}

/** 홈택스 수집 잡 목록 (우선순위 순서) */
function buildHometaxJobs(nowYear, years) {
  const base = "/api/v1.0/hometaxsimpleauth";
  const jobs = [
    { key: "help", label: "종합소득세 신고도움", path: `${base}/uternaat32`, plain: { Year: String(nowYear - 1) } },
    { key: "napbuIncome", label: "종합소득세 납부서", path: `${base}/uternaaz110/jonghabsodeugse/napbu` },
    { key: "napbuVat", label: "부가가치세 납부서", path: `${base}/uternaaz110/bugagachise/napbu` },
    { key: "napbuWht", label: "원천세 납부서", path: `${base}/uternaaz111/woncheonse/napbu` }
  ];
  for (const y of years) {
    jobs.push({ key: "sales", year: y, label: `전자세금계산서 매출 ${y}`, path: `${base}/uteetbda01/maechul`, plain: { Year: String(y) } });
    jobs.push({ key: "purchase", year: y, label: `전자세금계산서 매입 ${y}`, path: `${base}/uteetbda01/maeib`, plain: { Year: String(y) } });
  }
  jobs.push({ key: "cashSales", label: "현금영수증 매출", path: `${base}/utecrcb013` });
  jobs.push({ key: "cashPurchase", label: "현금영수증 매입", path: `${base}/utecrcb005` });
  jobs.push({ key: "payroll", label: "지급명세서 제출내역", path: `${base}/atesfzaa001r04/myeongseseo/list`, optional: true });
  return jobs;
}

/** 잡 하나 실행 (재시도 포함). 결과: { job, res, attempts, sampleKeys } */
async function runSingleJob(session, body, bizEnc, job) {
  let payload;
  try {
    payload = await flatAuthPayload(session, body, job.plain, bizEnc);
  } catch (e) {
    return { job, res: { Status: "ERROR", Message: e.message }, attempts: 0 };
  }
  let res = null;
  let attempts = 0;
  for (let i = 1; i <= 2; i++) {
    attempts = i;
    try {
      res = await sendTilko(session, job.path, payload);
    } catch (e) {
      res = { Status: "ERROR", Message: `네트워크 오류: ${e.message}` };
    }
    if (res.Status === "OK") break;
    if (i === 2 || !isRetryable(res)) break;
    await sleep(500 + Math.floor(Math.random() * 400));
  }
  let sampleKeys = null;
  if (res?.Status === "OK") {
    const rows = findArray(res);
    if (rows && rows.length && rows[0] && typeof rows[0] === "object") sampleKeys = Object.keys(rows[0]).slice(0, 12);
  }
  // 사이트가 "자료 없음"을 예외로 돌려 주는 경우(전자세금계산서 미발급 연도 등)를
  // 오류와 구분해 표시한다.
  const emptyLike = res?.Status !== "OK" && /개체 참조가 개체의 인스턴스로 설정되지 않았습니다/.test(String(res?.TargetMessage || res?.Message || ""));
  return { job, res, attempts, sampleKeys, emptyLike };
}

/**
 * 17개 호출을 한꺼번에 Promise.all 로 보내면 Cloudflare 동시 연결(6개)에 걸려
 * 대부분이 틸코에 닿지도 못하고 죽는다. 작은 배치(기본 3개)로 나눠 순차 실행하고,
 * 인증 오류가 반복되면 남은 호출을 건너뛴다(실패 호출도 과금되는 경로가 있음).
 */
async function runHometaxJobs(session, body, bizEnc, jobs, prefetched = {}, concurrency = 3) {
  const results = new Array(jobs.length);
  let cursor = 0;
  let authErrors = 0;
  let aborted = false;

  const runOne = async (job) => {
    const r = await runSingleJob(session, body, bizEnc, job);
    const msg = String(r.res?.Message || r.res?.TargetMessage || "");
    if (r.res?.Status !== "OK" && /토큰 검증 실패|인증이 완료되지|인증을 진행할 수 없습니다|로그인 요청이 실패|세션이 만료/.test(msg)) {
      authErrors += 1;
      if (authErrors >= 3) aborted = true;
    } else if (r.res?.Status === "OK") {
      authErrors = 0;
    }
    return r;
  };

  const workers = Array.from({ length: Math.max(1, Math.min(concurrency, jobs.length)) }, async () => {
    for (;;) {
      const idx = cursor++;
      if (idx >= jobs.length) return;
      const job = jobs[idx];
      if (prefetched[job.key]) {
        results[idx] = prefetched[job.key];
        continue;
      }
      if (aborted) {
        results[idx] = {
          job,
          res: { Status: "SKIPPED", Message: "간편인증 오류가 반복되어 나머지 조회를 생략했습니다(포인트 보호)." },
          attempts: 0,
          skipped: true
        };
        continue;
      }
      results[idx] = await runOne(job);
    }
  });
  await Promise.all(workers);
  return results;
}

/** 사업자번호가 필요 없는 첫 호출(신고도움)로 인증 상태를 최종 확인 */
async function probeHometaxAuth(session, body, nowYear) {
  const job = {
    key: "help",
    label: "종합소득세 신고도움",
    path: "/api/v1.0/hometaxsimpleauth/uternaat32",
    plain: { Year: String(nowYear - 1) }
  };
  return runSingleJob(session, body, {}, job);
}

/** 메시지에서 HTML 태그·줄바꿈을 걷어내고 길이를 줄인다 */
function cleanMessage(msg) {
  if (!msg) return null;
  return String(msg)
    .replace(/<br\s*\/?>/gi, " ")
    .replace(/<[^>]+>/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 300);
}

/** 재시도할 만한 일시 오류인지 (인증·파라미터 오류는 재시도하지 않는다) */
function isRetryable(res) {
  if (!res) return true;
  const code = Number(res.ErrorCode || 0);
  if (res._http && res._http >= 500) return true;
  if (res._http === 429) return true;
  const msg = String(res.TargetMessage || res.Message || "");
  if (/토큰 검증 실패|인증이 완료되지|인증을 진행할 수 없습니다|로그인 요청이 실패|매개 변수 이름|8801026|예기치 않은 오류/.test(msg)) return false;
  if (code === 8801026 || code === 8801009) return false;
  return /일시적|잠시|시간 ?초과|timeout|과부하|부하|다시 시도|잠시 후/.test(msg);
}

/** 실패 사유를 화면 문구로 정리 */
function buildHometaxNotes(diagnostics, { nowYear }) {
  const notes = [];
  const hard = diagnostics.filter((d) => !d.ok && !d.optional && !d.skipped && !d.empty);
  const skipped = diagnostics.filter((d) => d.skipped);
  const emptyData = diagnostics.filter((d) => d.empty);

  if (emptyData.length) {
    notes.push(
      `${emptyData.length}건은 해당 연도 자료(전자세금계산서 발행·수취 내역 등)가 없어 빈 결과로 돌아왔습니다(사이트 응답 오류 문구). 발행 내역이 있는 연도는 집계에 반영됩니다.`
    );
  }

  if (hard.length) {
    const authFail = hard.filter((d) => /토큰 검증 실패|인증이 완료되지|인증을 진행할 수 없습니다|로그인 요청이 실패|세션이 만료/.test(String(d.message || "")));
    if (authFail.length === hard.length && authFail.length > 0) {
      notes.push("홈택스 간편인증 로그인이 되지 않아 자료를 가져오지 못했습니다. 인증을 다시 요청한 뒤 스마트폰 승인 후 조회해 주세요.");
    } else {
      notes.push(`자료 ${hard.length}건을 가져오지 못했습니다. 아래 '조회 진단'에서 API별 사유를 확인할 수 있습니다.`);
    }
    const groups = new Map();
    for (const d of hard) {
      const key = `${d.errorCode || ""}|${d.message || "사유 미상"}`;
      const g = groups.get(key) || { count: 0, code: d.errorCode, message: d.message, labels: [] };
      g.count += 1;
      if (g.labels.length < 3) g.labels.push(d.label);
      groups.set(key, g);
    }
    [...groups.values()]
      .sort((a, b) => b.count - a.count)
      .slice(0, 2)
      .forEach((g) => {
        const tail = g.count > g.labels.length ? ` 외 ${g.count - g.labels.length}건` : "";
        notes.push(`${g.labels.join(", ")}${tail} → ${g.message || "사유 미상"}${g.code ? ` (코드 ${g.code})` : ""}`);
      });
  } else if (diagnostics.some((d) => d.ok) && !emptyData.length) {
    const empty = diagnostics.filter((d) => d.ok && (d.key === "sales" || d.key === "purchase") && !d.keys?.length);
    if (empty.length) notes.push(`${empty.length}개 연도의 전자세금계산서 내역이 없습니다(미발급·거래 없음).`);
  }

  const payroll = diagnostics.find((d) => d.key === "payroll");
  if (payroll && !payroll.ok && !payroll.skipped) {
    if (payroll.http === 404) notes.push("지급명세서 제출내역 API는 이 계정에서 열려 있지 않습니다(HTTP 404). 필요하면 틸코 고객센터(1670-2822)에 문의하세요.");
    else if (payroll.message) notes.push("지급명세서 제출내역 조회 실패: " + payroll.message);
  }

  if (skipped.length) {
    notes.push(`간편인증 오류가 반복되어 남은 조회 ${skipped.length}건은 실행하지 않았습니다(포인트 소모 방지).`);
  }

  if (!notes.length && !diagnostics.some((d) => d.ok)) {
    notes.push(`${nowYear}년 기준 자료를 받았지만 표시할 금액이 없습니다.`);
  }
  return notes;
}

async function collectHometax(session, body, bizNo, opts = {}) {
  const nowYear = new Date().getFullYear();
  const years = [];
  for (let i = 0; i < YEARS_BACK; i++) years.push(nowYear - i);

  if (!bizNo) {
    return { ok: false, message: "조회할 사업자등록번호가 없습니다.", years: [], documents: [], notes: [], diagnostics: [] };
  }

  const bizEnc = { BusinessNumber: bizNo };
  const jobs = buildHometaxJobs(nowYear, years);
  const prefetched = opts.prefetched || {};

  const results = await runHometaxJobs(session, body, bizEnc, jobs, prefetched);

  const byKey = {};
  for (const r of results) {
    if (r.job.year) byKey[r.job.key + ":" + r.job.year] = r;
    else byKey[r.job.key] = r;
  }
  const resOf = (k) => byKey[k]?.res;

  const yearRows = years.map((y) => {
    const row = emptyYear(y);
    const s = byKey["sales:" + y];
    const p = byKey["purchase:" + y];
    const sRows = findArray(s?.res) || [];
    const pRows = findArray(p?.res) || [];
    row.salesCount = sRows.length;
    row.purchaseCount = pRows.length;
    row.sales = sumAmount(sRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "TotalPrice", "HapGyeGeumAk"]);
    row.purchases = sumAmount(pRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "TotalPrice", "HapGyeGeumAk"]);
    row.salesStatus = s?.res?.Status || null;
    row.purchaseStatus = p?.res?.Status || null;
    return row;
  });

  const cashSalesRows = findArray(resOf("cashSales")) || [];
  const cashPurchaseRows = findArray(resOf("cashPurchase")) || [];
  const cashSalesTotal = sumAmount(cashSalesRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "TotalPrice"]);
  const cashPurchaseTotal = sumAmount(cashPurchaseRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "TotalPrice"]);

  // 납부서: 금액 필드를 합산하고 PDF 동봉 여부를 기록
  const taxDocs = {};
  let taxPaidTotal = 0;
  for (const [key, label] of [
    ["napbuIncome", "종합소득세 납부서"],
    ["napbuVat", "부가가치세 납부서"],
    ["napbuWht", "원천세 납부서"]
  ]) {
    const res = resOf(key);
    const rows = findArray(res) || [];
    const amount = sumAmount(rows, ["NapBuAmt", "NapBuGeumAk", "TaxAmt", "TotalAmount", "Amount", "Amt", "NapBuSeak"]);
    taxDocs[key] = {
      label,
      status: res?.Status || null,
      errorCode: res?.ErrorCode ?? null,
      message: cleanMessage(res?.TargetMessage || res?.Message) || null,
      count: rows.length,
      amount,
      hasPdf: hasPdf(res)
    };
    taxPaidTotal += amount;
  }

  const helpRes = resOf("help");
  const helpRows = findArray(helpRes) || [];
  const help = helpRows[0] || (typeof helpRes?.Result === "object" ? helpRes.Result : null);
  const payrollRows = findArray(resOf("payroll")) || [];
  const payrollTotal = sumAmount(payrollRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "JigeubGeumAk"]);

  const diagnostics = results.map((r) => ({
    key: r.job.key,
    label: r.job.label,
    year: r.job.year || null,
    path: r.job.path,
    optional: Boolean(r.job.optional),
    ok: r.res?.Status === "OK",
    http: r.res?._http ?? null,
    status: r.res?.Status || null,
    errorCode: r.res?.ErrorCode ?? null,
    message: cleanMessage(r.res?.TargetMessage || r.res?.Message) || null,
    attempts: r.attempts,
    skipped: Boolean(r.skipped),
    empty: Boolean(r.emptyLike),
    keys: r.sampleKeys
  }));

  const notes = buildHometaxNotes(diagnostics, { nowYear });

  return {
    ok: true,
    years: yearRows,
    cash: { sales: cashSalesTotal, purchase: cashPurchaseTotal, salesCount: cashSalesRows.length, purchaseCount: cashPurchaseRows.length },
    taxDocs,
    taxPaidTotal,
    help: help
      ? {
          year: help.year || String(nowYear - 1),
          bookingDuty: help.bookingDutyGubun || null,
          expenseRate: help.appRatio || null,
          taxGuideType: help.taxGuideType || null,
          hasPdf: hasPdf(helpRes)
        }
      : null,
    payroll: { count: payrollRows.length, total: payrollTotal, status: resOf("payroll")?.Status || null },
    summary: {
      total: diagnostics.length,
      ok: diagnostics.filter((d) => d.ok).length,
      failed: diagnostics.filter((d) => !d.ok && !d.empty).length,
      empty: diagnostics.filter((d) => d.empty).length
    },
    diagnostics,
    notes
  };
}

/* ------------------------------------------------------------------ */
/* 예상 환급액 산출 (조세특례제한법 기준, 만원 단위)                      */
/* ------------------------------------------------------------------ */

const CREDIT = {
  // 통합고용세액공제(2024~) 중소기업 1인당 공제 (만원, 1년차 기준)
  youth: { metro: 1450, nonMetro: 1550 },
  general: { metro: 850, nonMetro: 950 },
  // 사회보험료 세액공제(중소기업) 1인당 (만원)
  socialYouth: 220,
  socialGeneral: 110,
  // 노란우산공제 소득공제 한도(만원) & 최소 세율 가정
  noranLimit: 500
};

function estimateRefund({ years, taxPaidTotal, employees, youthEmployees, metro, cashSales }) {
  const lines = [];
  let min = 0;
  let max = 0;

  const salesTotal = years.reduce((a, y) => a + (y.sales || 0), 0) + (Number(cashSales) || 0);
  const purchaseTotal = years.reduce((a, y) => a + (y.purchases || 0), 0);

  // 수집된 자료가 전혀 없으면 금액을 만들지 않는다.
  if (!(salesTotal > 0) && !(taxPaidTotal > 0) && !(employees > 0)) {
    return { min: 0, max: 0, lines: [], salesTotal, purchaseTotal, basis: { employees: employees ?? null, youthEmployees: youthEmployees ?? null, taxPaidTotal, cashSales: Number(cashSales) || 0, metro: Boolean(metro) } };
  }

  if (employees && employees > 0) {
    const y = Math.min(youthEmployees || 0, employees);
    const g = Math.max(employees - y, 0);
    const empUnitMin = y * (metro ? CREDIT.youth.metro : CREDIT.youth.nonMetro) + g * (metro ? CREDIT.general.metro : CREDIT.general.nonMetro);
    lines.push({
      label: "통합고용세액공제",
      min: Math.round(empUnitMin * 0.6),
      max: Math.round(empUnitMin * 1.0),
      note: `청년 ${y}명 · 그 외 ${g}명 (1인당 ${metro ? "수도권" : "지방"} 기준)`
    });
    const social = y * CREDIT.socialYouth + g * CREDIT.socialGeneral;
    lines.push({ label: "사회보험료 세액공제", min: Math.round(social * 0.6), max: social, note: "고용보험료·산재보험료 납부분 기준" });
  }

  // 노란우산공제·연금계좌 등 소득공제성 항목은 인원과 무관하게 최소 여지로 제시
  lines.push({
    label: "노란우산공제·연금계좌 등 소득공제 누락분",
    min: 0,
    max: Math.round(CREDIT.noranLimit * 0.22 * 1.3),
    note: "가입 여부 확인 후 확정 (미가입 시 공제 불가)"
  });

  for (const l of lines) {
    min += l.min;
    max += l.max;
  }

  // 실제 납부세액을 넘는 환급은 불가능하므로 상한을 납부세액으로 제한
  if (taxPaidTotal > 0) {
    min = Math.min(min, Math.round(taxPaidTotal * 0.9));
    max = Math.min(max, taxPaidTotal);
  }

  if (max === 0 && salesTotal > 0 && taxPaidTotal > 0) {
    // 데이터는 있으나 공제 항목을 특정할 수 없는 경우: 규모 기반 참고 구간
    // (납부세액이 확인되지 않으면 환급액을 만들어 내지 않는다 — 납부하지 않은 세금은 돌려받을 수 없다)
    const base = Math.round(Math.max(50, Math.min(300, (salesTotal / 100000000) * 8)));
    min = base;
    max = Math.round(base * 2.2);
    lines.push({ label: "규모 기반 참고 구간", min, max, note: "사업 규모만 반영한 참고값" });
  }

  return {
    min,
    max,
    lines,
    salesTotal,
    purchaseTotal,
    basis: {
      employees: employees ?? null,
      youthEmployees: youthEmployees ?? null,
      taxPaidTotal,
      cashSales: Number(cashSales) || 0,
      metro: Boolean(metro)
    }
  };
}

/* ------------------------------------------------------------------ */
/* 고용·산재토탈서비스 (2단계)                                          */
/* ------------------------------------------------------------------ */

/**
 * 고용·산재토탈서비스 — 틸코 공식 v2.0 규격.
 * (2026-12-10 데모 페이지 "Json 형식으로 보기" 원문으로 확정. 이전 문서 요약의
 *  "Auth 전 필드 암호화" 표기는 잘못된 안내였다 — 실제 요청 템플릿은 아래와 같다.)
 *
 *  SimpleAuthRequest   { IdentityNumber:ENC, PrivateAuthType, UserName:ENC, UserCellphoneNumber:ENC }   (평면)
 *  LoginCheck          { Auth: { IdentityNumber:ENC, PrivateAuthType, UserName:ENC, UserCellphoneNumber:ENC,
 *                                Token, CxId, TxId, ReqTxId }, UserGroupFlag, IndividualFlag }
 *  SelectGeunrojaGyIryeok { Auth: {…}, BusinessNumber, UserGroupFlag, IndividualFlag,
 *                                GwanriNo, BoheomFg, GyStatusCd, GeunrojaNm, GeunrojaRgNo:ENC }
 *  SelectBosuJeopsuList   { Auth: {…}, BusinessNumber, UserGroupFlag, IndividualFlag, BoheomYear, GwanriNo }
 *
 * 핵심 두 가지
 *  1) Auth 객체에는 신원(주민번호·성명·휴대폰)과 간편인증 토큰만 들어간다.
 *     UserGroupFlag·IndividualFlag·BusinessNumber·BoheomYear 등은 Auth 밖 최상위 필드다.
 *  2) 암호화 대상은 IdentityNumber·UserName·UserCellphoneNumber 뿐이다.
 *     PrivateAuthType·토큰·플래그·사업자번호·보험구분은 평문으로 보낸다.
 *     (암호문을 평문 자리에 넣으면 틸코가 HTTP 500 "An error has occurred." 로 끊는다.)
 *
 * 로그인 대상은 사업장(1), 주체는 대표자(1)를 기본으로 한다(개인사업자 자가조회).
 * reqBody 에 userGroupFlag / individualFlag / gwanriNo 를 넣으면 그 값이 우선한다.
 */
function comwelFlags(body) {
  return {
    group: String(body.userGroupFlag || "1"),
    individual: String(body.individualFlag || "1")
  };
}

/** 빈 값은 아예 보내지 않는다(틸코가 빈 문자열도 파라미터로 읽는다) */
function plainFields(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj || {})) {
    if (v !== undefined && v !== null && v !== "") out[k] = String(v);
  }
  return out;
}

/**
 * 빈 문자열도 그대로 보낸다 — 필드를 **생략**하면 틸코 C# 백엔드가 널 참조로 죽는다.
 * (2026-12-10 16:23 프로브: `GwanriNo` 생략 → `ErrorCode 7701001`
 *  "개체 참조가 개체의 인스턴스로 설정되지 않았습니다." / `GwanriNo: ""` → 정상 규격 통과)
 * undefined·null 만 건너뛴다.
 */
function explicitFields(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj || {})) {
    if (v === undefined || v === null) continue;
    out[k] = String(v);
  }
  return out;
}

/**
 * v2.0 공통 요청 본문: Auth(신원 암호화 + 토큰 평문) + 최상위 조건 필드.
 *
 * ⚠ 2026-12-10 실측 정정: 최상위 `BusinessNumber` 는 **AES 암호문**이어야 한다.
 *   평문 사업자번호를 넣으면 두 데이터 API(SelectGeunrojaGyIryeok / SelectBosuJeopsuList)가
 *   HTTP 500 "An error has occurred." 로 즉시 끊긴다(포인트 차감 없음) — 실제로 12:13 실테스트가
 *   이 값 때문에 데이터 호출 전부 실패했다. 같은 본문에서 BusinessNumber 만 암호화하면
 *   HTTP 500 이 사라지고 정상 응답 경로(200 · 틸코 오류 코드)로 들어간다.
 *   반면 `UserGroupFlag`·`IndividualFlag`·`BoheomFg`·`GyStatusCd`·`BoheomYear` 는 평문이 정상이다
 *   (평문으로 보내도 500 이 나지 않음).
 *   `GwanriNo`(관리번호)는 **평문**이며 빈 값이어도 키를 반드시 보낸다(생략 시 7701001) — 아래 extraExplicit 참고.
 */
async function comwelPayload(aesKey, body, extraPlain = {}, extraEnc = {}, extraExplicit = {}) {
  const { group, individual } = comwelFlags(body);
  const auth = {
    ...(await encryptFields(
      {
        IdentityNumber: digits(body.jumin || body.juminFormatted),
        UserName: body.userName,
        UserCellphoneNumber: digits(body.phone)
      },
      aesKey
    )),
    ...plainFields({
      PrivateAuthType: String(body.authType ?? "0"),
      Token: body.token,
      CxId: body.cxId,
      TxId: body.txId,
      ReqTxId: body.reqTxId
    })
  };
  return {
    Auth: auth,
    UserGroupFlag: group,
    IndividualFlag: individual,
    ...plainFields(extraPlain),
    ...(await encryptFields(extraEnc, aesKey)),
    // 빈 문자열이라도 반드시 실려야 하는 필드(생략 시 7701001)
    ...explicitFields(extraExplicit)
  };
}

/** 고용·산재토탈 인증 승인 여부 (20P) */
async function comwelLoginCheck(apiKey, body) {
  return callTilko(apiKey, "/api/v2.0/KcomwelSimpleAuth/LoginCheck", (aesKey) => comwelPayload(aesKey, body));
}

/**
 * 고용·산재토탈 데이터 호출 (path + 최상위 조건 필드: 평문/암호문/빈 문자열 명시 분리)
 * extraExplicit 은 값을 비우더라도 키를 반드시 보낸다 — SelectGeunrojaGyIryeok 의 `GwanriNo`,
 * SelectBosuJeopsuList 의 `GwanriNo` 가 여기에 해당한다(생략 시 7701001).
 */
async function comwelDataCall(apiKey, body, path, extraPlain = {}, extraEnc = {}, extraExplicit = {}) {
  return callTilko(apiKey, path, (aesKey) => comwelPayload(aesKey, body, extraPlain, extraEnc, extraExplicit));
}

/** 토큰 자체가 검증되지 않은 응답(만료·재사용·위조) — 승인 대기와 구분해 재요청을 안내한다. */
function isTokenExpired(res) {
  if (!res) return false;
  const code = String(res.TargetCode || "");
  const msg = String(res.TargetMessage || res.Message || "");
  return /OACX_TOKEN_ERROR/i.test(code) || /토큰 검증 실패/.test(msg);
}

/**
 * 승인 전 응답(토큰 검증 실패·미인증)의 문구 패턴.
 * Result === false 하나만으로 '대기'로 묶으면, 근로복지공단이 사유와 함께 거절한 응답
 * (사업장 미가입·대표자 불일치 등)까지 전부 "아직 승인이 확인되지 않았습니다"로 가려진다.
 *
 * ⚠ 2026-12-10 보강: 간편인증 앱에서 승인하기 전에는 틸코/근로복지공단이
 * "토큰 검증 실패"·"인증이 완료되지 않았습니다"·"인증 진행 중"·"응답 없음" 같은
 * 미승인 문구를 돌려준다. 이 문구를 놓치면 첫 폴링(12초)에서 곧바로 "인증이 안 됐다"로
 * 멈춰 버리므로(사용자 12:13 실테스트 증상), 미승인 계열 표현을 넓게 담는다.
 * 명백한 거절/만료는 AUTH_REJECT_RE 에서 먼저 걸러 '대기'로 묶지 않는다.
 */
const AUTH_PENDING_RE = /토큰 검증 실패|토큰이 유효하지|인증이 완료되지|인증을 완료하지|인증 미완료|미승인|승인이 확인되지|승인 대기|인증 대기|인증 진행|진행 중|인증을 진행할 수 없습니다|로그인 요청이 실패|서명 대기|서명을 기다|응답이 없|응답을 기다|요청을 기다|아직 인증/;

/** 명백한 거절·만료 문구 — 이 경우에는 '대기'가 아니라 사유를 보여 주고 폴링을 멈춘다. */
const AUTH_REJECT_RE = /유효\s*시간.*(만료|지났|초과)|만료되었|사업장(이|은)?\s*(존재하지|없)|등록된 사업장이 없|가입되어 있지 않|가입되지 않|등록되어 있지 않|일치하지 않|명의가 다릅/;

/** 간편인증 요청 후 이 시간 안의 토큰 오류는 "아직 승인 전"으로 본다(사용자가 앱에서 승인하는 시간). */
const COMWEL_TOKEN_GRACE_MS = 180000; // 3분
function isAuthPending(res) {
  const msg = String((res && (res.Message || res.TargetMessage)) || "");
  return AUTH_PENDING_RE.test(msg);
}

/**
 * 틸코가 사유를 주지 않고 실패하는 응답인지.
 *  - 미승인 세션에서 logincheck 계열이 HTTP 500 "An error has occurred." 만 돌려주는 경우가 있다.
 *  - 이때는 "승인 전"과 "진짜 오류"를 구분할 수 없으므로 확인 불가(대기)로 다룬다.
 */
function isGenericTilkoError(res) {
  if (!res || res.Status === "OK") return false;
  const msg = String(res.TargetMessage || res.Message || "").trim();
  if (/^an error has occurred\.?$/i.test(msg)) return true;
  if (/^HTTP 5\d\d$/i.test(msg)) return true;
  if (!msg) return true;
  return false;
}

/** 틸코 내부 정보·API키·포인트 문구 마스킹 */
function redactTilkoInternal(msg) {
  if (!msg) return null;
  return String(msg)
    .replace(/([A-Za-z0-9_-]*API[-_ ]?KEY[^0-9A-Za-z]*)[0-9A-Za-z_-]{8,}/gi, "$1***")
    .replace(/\b[0-9a-f]{24,}\b/gi, "***");
}

/** 고객 화면에 내보내도 되는 안전한 메시지인지 검증하고, 내부 오류/키 노출은 fallback으로 치환 */
function safeCustomerMessage(msg, fallback = "일시적으로 조회를 진행할 수 없습니다. 잠시 후 다시 시도해 주세요.") {
  const t = cleanMessage(msg);
  if (!t) return fallback;
  if (/(API[-_ ]?KEY|틸코|tilko|포인트|잔여|Token|CxId|TxId|ReqTxId|ErrorLog|Exception|Object reference|개체 참조|An error has occurred|HTTP 5\d\d|\b[0-9a-f]{16,}\b)/i.test(t)) {
    return fallback;
  }
  return /[가-힣]/.test(t) ? t : fallback;
}

/** 틸코 응답 다이내믹 진단값 (고객 화면에는 내보내지 않는다) */
function tilkoDiag(res) {
  if (!res) return null;
  return {
    status: res.Status || null,
    errorCode: res.ErrorCode ?? null,
    message: redactTilkoInternal(cleanMessage(res.TargetMessage || res.Message)) || null,
    targetCode: res.TargetCode || null,
    errorLog: redactTilkoInternal(cleanMessage(res.ErrorLog)) || null,
    http: res._http ?? null
  };
}

/**
 * 틸코 오류 응답을 화면 문구로 (내부 키·원문 차단) */
function tilkoErr(res) {
  if (!res) return null;
  return safeCustomerMessage(res.TargetMessage || res.Message, "자료를 자동으로 불러오지 못했습니다. 담당 세무사가 직접 확인합니다.");
}

/**
 * 데이터 API 실패를 고객에게 보여 줄 수 있는 한글 안내로 바꾼다.
 *  1) 틸코/근로복지공단이 한글 사유를 주면 그 사유를 그대로
 *  2) 아니면 오류 코드별 안내문
 *  3) 그래도 없으면 null (화면은 기본 문구를 쓴다)
 */
function comwelFailReason(res) {
  if (!res) return null;
  const reason = customerReason(res);
  if (reason) return reason;
  const code = Number(res.ErrorCode);
  const map = {
    7701001: "근로복지공단 조회 중 일시 오류가 발생했습니다(오류 코드 7701001).",
    7701002: "조회에 필요한 값이 빠져 근로복지공단 조회를 하지 못했습니다(오류 코드 7701002).",
    8801009: "간편인증 세션이 유효하지 않아 근로복지공단 조회를 하지 못했습니다(오류 코드 8801009).",
    8801026: "조회 요청 형식이 맞지 않아 근로복지공단 조회를 하지 못했습니다(오류 코드 8801026).",
    8801027: "조회 요청 형식이 맞지 않아 근로복지공단 조회를 하지 못했습니다(오류 코드 8801027)."
  };
  if (code && map[code]) return map[code];
  if (res._http === 500) return "근로복지공단 조회 서버가 요청을 처리하지 못했습니다(오류 코드 500).";
  return null;
}

/** 실패한 데이터 호출의 오류 코드를 한 곳에 모아 내려준다(고객 화면에는 쓰지 않는다). */
function comwelFailureCodes(worker, payroll) {
  const pick = (r) =>
    r
      ? {
          errorCode: r.ErrorCode ?? null,
          targetCode: r.TargetCode || null,
          status: r.Status || null,
          http: r._http ?? null
        }
      : null;
  return { workers: pick(worker), payroll: pick(payroll) };
}

/**
 * 틸코가 내려준 '실제 사유'(한글)만 뽑는다. 대기 안내 문구·내부 문구·영문 코드는 null.
 * 예: "사업장이 존재하지 않습니다", "대표자 정보가 일치하지 않습니다"
 */
function customerReason(res) {
  const msg = cleanMessage(res && (res.TargetMessage || res.Message));
  if (!msg) return null;
  if (AUTH_PENDING_RE.test(msg)) return null;
  return safeCustomerMessage(msg, "") || null;
}

/**
 * LoginCheck 응답 판정 — 승인 / 만료 / 승인 대기 / 사유 있는 실패를 구분한다.
 *  - 승인 대기: 명확한 대기 문구, 사유 없는 틸코 오류(HTTP 500 "An error has occurred."),
 *              또는 Status="OK" + Result=false 인데 사유가 비어 있는 경우(판단 근거 없음).
 *  - 실패: 사유가 한글로 내려온 경우 → 그 사유를 그대로 화면에 전달한다.
 */
function comwelLoginVerdict(res, opts = {}) {
  const r = res || {};
  const approved = r.Status === "OK" && !(r.Result === false || r.Result === "false");
  if (approved) return { approved: true, expired: false, pending: false, reason: null };

  const msg = String(r.TargetMessage || r.Message || "");
  const tokenErr = isTokenExpired(r);
  const rejected = AUTH_REJECT_RE.test(msg);

  // 인증 요청 시각(authAt)을 알면 그 뒤 3분 안의 토큰 오류는 "승인 전"으로 본다.
  // authAt 이 없으면 만료로 단정하지 않고 대기 쪽으로 둔다(성급히 중단하지 않는 쪽이 안전).
  const authAt = Number(opts.authAt || 0);
  const elapsed = authAt > 0 ? Date.now() - authAt : null;
  const withinGrace = elapsed === null ? true : elapsed >= 0 && elapsed < COMWEL_TOKEN_GRACE_MS;
  const explicitExpired = /유효\s*시간.*(만료|지났|초과)|만료되었|expired/i.test(msg);

  const expired = !approved && (explicitExpired || (tokenErr && !withinGrace));
  // 사유가 없고(대기 문구·영문·내부 문구) 만료도 아니면 → 계속 기다린다.
  //  · 승인 전 미승인 문구, 사유 없는 HTTP 500, 알 수 없는 응답이 모두 여기로 온다.
  // 사유가 한글로 내려오면 → 그 사유를 보여 주고 폴링을 멈춘다(거절·미가입·불일치 등).
  let reason = expired ? null : customerReason(r);
  if (!reason && !expired && rejected) {
    // 거절 문구가 대기 문구 패턴과 겹쳐 걸러졌을 때의 보완(한글 사유만).
    reason = safeCustomerMessage(cleanMessage(msg), "") || null;
  }
  const pending = !approved && !expired && !reason;
  return { approved, expired, pending, reason, tokenErr, rejected, elapsed };
}

/* ------------------------------------------------------------------ */

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return json({ ok: true });
    const url = new URL(request.url);
    if (url.hostname === "check-tax.co.kr" && !url.pathname.startsWith("/api/") && (request.method === "GET" || request.method === "HEAD")) {
      return Response.redirect("https://www.check-tax.co.kr" + url.pathname + url.search, 301);
    }

    if (url.pathname === "/api/health") {
      return json({
        ok: true,
        tilko_configured: Boolean(env.TILKO_API_KEY),
        version: WORKER_VERSION,
        features: {
          flow: "v1.0(hometax)+v2.0(comwel)",
          shared_session: true,
          batch_concurrency: 3,
          diagnostics: true,
          skip_biz_list: true,
          auth_probe_fallback: true,
          biz_no_fallback: true,
          comwel_v2_spec: true,
          comwel_auth_scope: "identity-only",   // Auth=신원+토큰, 플래그·조건은 최상위
          comwel_auth_encrypted: "identity+businessno", // 암호화: IdentityNumber·UserName·UserCellphoneNumber·BusinessNumber
          comwel_bizno_encrypted: true,         // 2026-12-10: 평문 사업자번호 => 틸코 HTTP 500 (실측)
          comwel_gwanri_explicit: true,         // 2026-12-10.7: GwanriNo 빈 문자열도 항상 전송(생략 시 7701001)
          comwel_status_poll: true,
          comwel_pending_grace_ms: COMWEL_TOKEN_GRACE_MS,
          comwel_reason_detail: true,   // LoginCheck 실제 사유를 message/detail로 전달
          comwel_error_codes: true,     // 데이터 API 실패 시 ErrorCode/TargetCode를 errorCodes로 전달
          comwel_poll_interval_ms: 8000,
          comwel_poll_first_ms: 6000,       // 폰 승인 직후 첫 확인(짧게) — 이후 8초 간격
          comwel_poll_max: 8,
          comwel_check_retry: 3,            // 확인 중 미승인이면 4초 간격 3회 재확인(중단 없음)
          auto_chain: true,
          biz_status: true
        }
      });
    }

    /* ---------------- 홈택스 간편인증 요청 ---------------- */
    if (url.pathname === "/api/hometax/auth" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();
        // v1.0 계열이 정본 (v1.0 으로 발급한 세션만 v1.0 데이터 API 가 받아 준다)
        const result = await callTilko(
          env.TILKO_API_KEY,
          "/api/v1.0/hometaxsimpleauth/simpleauthrequest",
          async (aesKey) => ({
            PrivateAuthType: String(body.authType ?? "0"),
            ...(await encryptFields(
              { UserName: body.userName, BirthDate: digits(body.birthDate), UserCellphoneNumber: digits(body.phone) },
              aesKey
            ))
          })
        );
        const auth = normalizeAuth(result.ResultData || result.Result || null);
        const ok = result.Status === "OK" && Boolean(auth && auth.Token);
        return json({
          ok,
          status: result.Status,
          errorCode: result.ErrorCode,
          message: ok
            ? "간편인증 요청을 보냈습니다."
            : safeCustomerMessage(
                result.TargetMessage || result.Message,
                "간편인증 요청을 보내지 못했습니다. 잠시 후 다시 시도해 주세요."
              ),
          auth
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    /* ---------------- 홈택스 인증확인 + 자료수집 ---------------- */
    if (url.pathname === "/api/hometax/check" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();

        // 요청 전체에서 공개키/AES 키를 1회만 준비해 모든 호출이 재사용한다.
        const session = await createTilkoSession(env.TILKO_API_KEY);
        const wanted = digits(body.bizNo);

        // 1) 사업장 목록 (v1.0, 200P) — 인증 확인을 겸한다. 다른 사업장 재조회는
        //    프론트가 들고 있는 bizMeta 로 대체해 200P 를 아낀다.
        let authState = "unknown";
        let authMessage = null;
        let bizSummary = { allBiz: [], bizCount: 0, rawCount: 0 };
        let bizStatus = null;
        let bizMessage = null;
        let bizHttp = null;
        let bizSource = "hometax";

        if (body.skipBizList && wanted && Array.isArray(body.bizMeta) && body.bizMeta.length) {
          bizSummary = {
            bizName: body.bizMeta[0].bizName || null,
            bizNo: body.bizMeta[0].bizNo || null,
            bizType: body.bizMeta[0].bizType || null,
            addr: body.bizMeta[0].addr || null,
            bizStatus: body.bizMeta[0].bizStatus || null,
            bizStatusCode: body.bizMeta[0].bizStatusCode || null,
            bizClosed: body.bizMeta[0].bizClosed ?? null,
            bizClosedDate: body.bizMeta[0].bizClosedDate || null,
            openDate: body.bizMeta[0].openDate || null,
            bizCount: body.bizMeta.length,
            rawCount: body.bizMeta.length,
            allBiz: body.bizMeta
          };
          bizStatus = "CACHED";
          bizSource = "cache";
        } else {
          const bizRes = await sendTilko(session, "/api/v1.0/hometaxsimpleauth/mybusinessregistrations2", await flatAuthPayload(session, body));
          const cls = classifyAuthRes(bizRes);
          bizStatus = bizRes?.Status || null;
          bizHttp = bizRes?._http ?? null;
          bizMessage = cleanMessage(bizRes?.TargetMessage || bizRes?.Message);
          if (cls === "ok") {
            bizSummary = summarizeBiz(bizRes);
            authState = "ok";
          } else if (cls === "pending") {
            authState = "pending";
            authMessage = bizMessage || authMessage;
          }
        }

        // 2) 사업장 목록으로 판정이 안 되면 완료여부 확인 (v1.0, 20P).
        //    미승인 세션이면 HTTP 500 만 오고 사유가 없어 "확인 불가"로 남긴다.
        if (authState === "unknown") {
          const checkRes = await sendTilko(session, "/api/v1.0/hometaxsimpleauth/logincheck", await flatAuthPayload(session, body));
          const cls = classifyAuthRes(checkRes);
          const msg = cleanMessage(checkRes.TargetMessage || checkRes.Message);
          if (cls === "ok") authState = "ok";
          else if (cls === "pending") {
            authState = "pending";
            authMessage = msg || authMessage;
          }
        }

        if (authState === "pending") {
          return json({
            ok: false,
            authenticated: false,
            status: "Error",
            errorCode: null,
            message: authMessage || "아직 인증이 완료되지 않았습니다. 스마트폰에서 승인한 뒤 다시 눌러 주세요."
          });
        }

        // 3) 사업자번호는 요청값 → 홈택스 사업장 목록 순으로 고른다.
        const selected =
          (bizSummary.allBiz || []).find((b) => digits(b.bizNo) === wanted) ||
          (bizSummary.allBiz || []).find((b) => digits(b.bizNo)) ||
          null;
        const bizNo = wanted || (selected ? digits(selected.bizNo) : "");

        // 3-1) 홈택스 사업장 목록이 비었으면 "(등록된 사업장 없음)" 대신 사용자가 입력한
        //      사업자번호를 사업장으로 채운다. 화면·시트가 실제 조회 대상과 같아진다.
        if (!(bizSummary.allBiz || []).length) {
          const rawCount = Number(bizSummary.rawCount || 0);
          bizSummary = bizSummaryFromInput(wanted || bizNo, rawCount);
          bizSource = bizNo ? "input" : "none";
        } else {
          bizSource = bizSource === "cache" ? "cache" : "hometax";
        }
        const selectedBiz =
          selected ||
          (bizNo
            ? {
                bizNo,
                bizName: null,
                bizType: null,
                addr: null,
                bizStatus: bizSummary.bizStatus || null,
                bizStatusCode: bizSummary.bizStatusCode || null,
                bizStatusDetail: bizSummary.bizStatusDetail || null,
                bizClosed: bizSummary.bizClosed ?? null,
                bizClosedDate: bizSummary.bizClosedDate || null,
                openDate: bizSummary.openDate || null,
                bizStatusNote: bizSummary.bizStatusNote || null
              }
            : null);

        // 4) 인증 여부가 아직 확정되지 않았으면(logincheck/mybiz 가 500) 사업자번호가
        //    필요 없는 첫 호출(신고도움)로 확인하고, 그 결과를 재사용한다.
        let prefetched = {};
        if (authState !== "ok") {
          const probe = await probeHometaxAuth(session, body, new Date().getFullYear());
          if (probe.res?.Status !== "OK") {
            return json({
              ok: false,
              authenticated: false,
              status: probe.res?.Status || null,
              errorCode: probe.res?.ErrorCode ?? null,
              message: safeCustomerMessage(
                probe.res?.TargetMessage || probe.res?.Message,
                "아직 홈택스 간편인증이 완료되지 않았습니다. 스마트폰에서 승인한 뒤 다시 눌러 주세요."
              ),
              diagnostics: [
                {
                  label: probe.job.label,
                  path: probe.job.path,
                  status: probe.res?.Status || null,
                  errorCode: probe.res?.ErrorCode ?? null,
                  message: cleanMessage(probe.res?.TargetMessage || probe.res?.Message),
                  http: probe.res?._http ?? null
                }
              ]
            });
          }
          prefetched = { help: probe };
          authState = "ok";
        }

        if (!bizNo) {
          return json({
            ok: false,
            authenticated: true,
            message: "홈택스 사업장 목록을 자동으로 가져오지 못했습니다. 사업자등록번호를 직접 입력하고 다시 조회해 주세요."
          });
        }

        const collected = await collectHometax(session, body, bizNo, { prefetched });

        const employeesInput = Number(body.employees || 0);
        const youthInput = Number(body.youthEmployees || 0);
        const estimation = estimateRefund({
          years: collected.years || [],
          taxPaidTotal: collected.taxPaidTotal || 0,
          employees: employeesInput || null,
          youthEmployees: youthInput || null,
          metro: body.metro !== false,
          cashSales: collected.cash?.sales || 0
        });

        return json({
          ok: true,
          authenticated: true,
          bizSummary,
          bizSource,
          bizStatus,
          bizMessage,
          bizList: { status: bizStatus, message: bizMessage, http: bizHttp, rows: bizSummary.rawCount || 0, source: bizSource },
          selectedBiz,
          data: collected,
          estimation
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    /* ---------------- 예상 환급액 재산출 (추가 조회 비용 없음) ---------------- */
    if (url.pathname === "/api/estimate" && request.method === "POST") {
      try {
        const body = await request.json();
        const estimation = estimateRefund({
          years: body.years || [],
          taxPaidTotal: Number(body.taxPaidTotal || 0),
          employees: Number(body.employees || 0) || null,
          youthEmployees: Number(body.youthEmployees || 0) || null,
          metro: body.metro !== false,
          cashSales: Number(body.cashSales || 0)
        });
        return json({ ok: true, estimation });
      } catch (err) {
        return json({ ok: false, message: err.message }, 400);
      }
    }

    /* ---------------- 고용·산재토탈서비스 (2단계) ---------------- */
    if (url.pathname === "/api/comwel/auth" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();
        const jumin = digits(body.jumin || body.juminFormatted);
        if (!body.userName || jumin.length !== 13 || !digits(body.phone)) {
          return json({
            ok: false,
            code: "MISSING_CREDENTIAL",
            message: "고용·산재토탈 간편인증에는 성함·주민등록번호 13자리·휴대폰번호가 모두 필요합니다."
          }, 400);
        }
        // v2.0 SimpleAuthRequest 는 평면 필드가 정본이다(IdentityNumber 필수).
        const result = await callTilko(env.TILKO_API_KEY, "/api/v2.0/KcomwelSimpleAuth/SimpleAuthRequest", async (aesKey) => ({
          PrivateAuthType: String(body.authType ?? "0"),
          ...(await encryptFields(
            {
              IdentityNumber: jumin,
              UserName: body.userName,
              UserCellphoneNumber: digits(body.phone)
            },
            aesKey
          ))
        }));
        const rawAuth = result.ResultData || result.Result || null;
        const auth = normalizeAuth(rawAuth) || (rawAuth && typeof rawAuth === "object" && rawAuth.Token ? { Token: rawAuth.Token, CxId: rawAuth.CxId, TxId: rawAuth.TxId, ReqTxId: rawAuth.ReqTxId } : null);
        const ok = result.Status === "OK" && Boolean(auth && auth.Token);
        return json({
          ok,
          status: result.Status,
          errorCode: result.ErrorCode,
          message: ok
            ? "고용·산재토탈 간편인증 요청을 보냈습니다."
            : safeCustomerMessage(
                result.TargetMessage || result.Message,
                "고용·산재토탈 인증을 진행하지 못했습니다. 담당 세무사가 직접 확인합니다."
              ),
          // 프론트는 이 값을 그대로 comwelSession 에 합쳐 /check · /status 로 넘긴다.
          auth: auth
            ? {
                token: auth.Token,
                cxId: auth.CxId,
                txId: auth.TxId,
                reqTxId: auth.ReqTxId,
                Token: auth.Token,
                CxId: auth.CxId,
                TxId: auth.TxId,
                ReqTxId: auth.ReqTxId
              }
            : null
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    /* ---------------- 고용·산재토탈 승인 확인 (20P, 폴링용) ---------------- */
    if (url.pathname === "/api/comwel/status" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();
        const res = await comwelLoginCheck(env.TILKO_API_KEY, body);
        const { approved, expired, pending, reason, tokenErr, elapsed } = comwelLoginVerdict(res, { authAt: body.authAt });
        return json({
          ok: true,
          authenticated: Boolean(approved),
          pending,
          expired,
          retry: expired,
          status: res.Status || null,
          errorCode: res.ErrorCode ?? null,
          elapsedMs: elapsed,
          message: approved
            ? "고용·산재토탈 인증이 확인되었습니다."
            : expired
            ? "간편인증 유효시간이 지났습니다. 고용·산재토탈 간편인증을 다시 요청해 주세요."
            : pending
            ? "아직 고용·산재토탈 인증 승인이 확인되지 않았습니다."
            : reason || "고용·산재토탈 인증 상태를 확인하지 못했습니다. 담당 세무사가 직접 확인합니다.",
          // 화면에서 실제 사유를 작은 글씨로 함께 보여 줄 수 있도록 별도 필드로도 내려준다.
          detail: !approved && !expired ? reason : null,
          diagnostics: tilkoDiag(res)
        });
      } catch (err) {
        return json({ ok: false, authenticated: false, message: err.message }, 500);
      }
    }

    if (url.pathname === "/api/comwel/check" && request.method === "POST") {
      if (!env.TILKO_API_KEY) return json({ ok: false, code: "MISSING_API_KEY", message: "TILKO_API_KEY가 설정되지 않았습니다." }, 503);
      try {
        const body = await request.json();
        const bizNo = digits(body.bizNo);
        if (!bizNo) {
          return json({
            ok: false,
            authenticated: false,
            code: "MISSING_BUSINESS_NUMBER",
            message: "사업자등록번호를 확인할 수 없어 고용·산재토탈 조회를 진행하지 않았습니다."
          }, 400);
        }

        // 로그인 대상 사업장의 주체 구분 (사업장=1, 대표자=1)
        const { group, individual } = comwelFlags(body);
        // Auth 객체에는 신원·토큰만. 최상위에서
        //   암호화: BusinessNumber (평문이면 틸코가 HTTP 500으로 끊는다 — 2026-12-10 실측)
        //   평문  : UserGroupFlag·IndividualFlag·BoheomFg·GyStatusCd·BoheomYear·GwanriNo·GeunrojaNm
        //   ⚠ GwanriNo 는 **빈 값이어도 반드시** 보낸다(생략하면 7701001 널 참조). 암호화하지 않는다.
        //     · GwanriNo "" + GeunrojaNm ""  → 8801009/OACX_TOKEN_ERROR (규격 통과, 16:23 프로브)
        //     · GwanriNo 생략               → 7701001 (개체 참조 오류)
        //   ⚠ GeunrojaRgNo(주민번호)는 보내지 않는다 — 빈 문자열도 암호화 필드라 9910017 복호화 오류.
        const commonPlain = { BoheomFg: "2", GyStatusCd: "3" }; // 산재+고용 전체 / 고용+종료+휴직 전체
        const commonEnc = { BusinessNumber: bizNo }; // 사업자번호(암호화)
        const gwanriNo = body.gwanriNo ? String(body.gwanriNo) : "";
        const geuExplicit = { GwanriNo: gwanriNo, GeunrojaNm: "" };
        const bosuExplicit = { GwanriNo: gwanriNo };

        // 1) 승인 확인 (20P) — 승인 전에 데이터를 호출하면 100P×2를 버리게 된다.
        const login = await comwelLoginCheck(env.TILKO_API_KEY, body);
        const { approved, expired, pending, reason, elapsed } = comwelLoginVerdict(login, { authAt: body.authAt });
        if (!approved) {
          return json({
            ok: false,
            authenticated: false,
            pending,
            expired,
            retry: expired,
            status: login.Status || null,
            errorCode: login.ErrorCode ?? null,
            elapsedMs: elapsed,
            message: expired
              ? "간편인증 유효시간이 지났습니다. 고용·산재토탈 간편인증을 다시 요청한 뒤 승인해 주세요."
              : pending
              ? "아직 고용·산재토탈 인증 승인이 확인되지 않았습니다. 스마트폰에서 승인한 뒤 다시 시도해 주세요."
              : reason || "고용·산재토탈 인증을 확인하지 못했습니다. 잠시 후 다시 시도해 주세요.",
            detail: expired ? null : reason,
            diagnostics: tilkoDiag(login)
          });
        }

        // 2) 근로자 고용정보 현황 (100P)
        const worker = await comwelDataCall(
          env.TILKO_API_KEY,
          body,
          "/api/v2.0/KcomwelSimpleAuth/SelectGeunrojaGyIryeok",
          commonPlain,
          commonEnc,
          geuExplicit
        );
        const workerRows = findArray(worker) || [];

        // 3) 보수총액 신고내역 (100P) — BoheomYear(YYYY) 필수(평문)
        const boheomYear = digits(body.boheomYear) || String(new Date().getFullYear() - 1);
        const payroll = await comwelDataCall(
          env.TILKO_API_KEY,
          body,
          "/api/v2.0/KcomwelSimpleAuth/SelectBosuJeopsuList",
          { BoheomYear: boheomYear },
          commonEnc,
          bosuExplicit
        );
        const payrollRows = findArray(payroll) || [];

        if (isAuthPending(worker) || isAuthPending(payroll)) {
          return json({
            ok: false,
            authenticated: false,
            pending: true,
            message: "아직 고용·산재토탈 인증이 완료되지 않았습니다. 스마트폰에서 승인한 뒤 다시 확인해 주세요.",
            detail: null,
            diagnostics: { workers: tilkoDiag(worker), payroll: tilkoDiag(payroll) }
          });
        }

        const gotData =
          worker.Status === "OK" ||
          payroll.Status === "OK" ||
          workerRows.length > 0 ||
          payrollRows.length > 0;

        if (!gotData) {
          // 사유·오류코드를 고객 화면 문구로 빠짐없이 전달한다(내부 키·영문 원문은 제외).
          const failReason = comwelFailReason(worker) || comwelFailReason(payroll);
          return json({
            ok: false,
            authenticated: true,
            message: "고용·산재토탈 근로자 내역을 자동으로 불러오지 못했습니다. 담당 세무사가 직접 확인합니다.",
            detail: failReason,
            errorCodes: comwelFailureCodes(worker, payroll),
            workers: { errorCode: worker.ErrorCode || null, targetCode: worker.TargetCode || null, message: tilkoErr(worker) },
            payroll: { errorCode: payroll.ErrorCode || null, targetCode: payroll.TargetCode || null, message: tilkoErr(payroll) },
            diagnostics: {
              workers: tilkoDiag(worker),
              payroll: tilkoDiag(payroll),
              // 다음 런에서 원인을 바로 볼 수 있도록 실제 전송한 규격을 남긴다.
              request: {
                userGroupFlag: group,
                individualFlag: individual,
                boheomYear,
                bizNo,
                boheomFg: commonPlain.BoheomFg,
                gyStatusCd: commonPlain.GyStatusCd,
                businessNumberEncrypted: true,
                gwanriNoSent: true,
                gwanriNoPlain: gwanriNo,
              }
            }
          });
        }

        return json({
          ok: true,
          authenticated: true,
          workers: {
            rows: workerRows.slice(0, 300),
            count: workerRows.length,
            status: worker.Status || null,
            errorCode: worker.ErrorCode || null,
            message: tilkoErr(worker)
          },
          payroll: {
            rows: payrollRows.slice(0, 300),
            count: payrollRows.length,
            total: sumAmount(payrollRows, ["TotalAmount", "SumAmount", "Amount", "Amt", "BosuChongAek", "SJB_NYEONGAN_BOSU_CHONGAK", "GYB_NYEONGAN_BOSU_CHONGAK"]),
            boheomYear,
            status: payroll.Status || null,
            errorCode: payroll.ErrorCode || null,
            message: tilkoErr(payroll)
          }
        });
      } catch (err) {
        return json({ ok: false, message: err.message }, 500);
      }
    }

    /* ---------------- static assets (HTML 은 캐시 금지) ---------------- */
    // 경정청구 전용 사이트: 메인(/)이 곧 경정청구 조회 페이지다.
    // /refund · /refund.html 로 들어와도 같은 HTML(index.html)을 그대로 렌더한다.
    let assetRequest = request;
    if ((request.method === "GET" || request.method === "HEAD") && (url.pathname === "/refund" || url.pathname === "/refund.html" || url.pathname === "/refund/")) {
      const assetUrl = new URL(request.url);
      assetUrl.pathname = "/index.html";
      assetRequest = new Request(assetUrl.toString(), { method: request.method, headers: request.headers });
    }
    const res = await env.ASSETS.fetch(assetRequest);
    const ctype = res.headers.get("content-type") || "";
    if (ctype.includes("text/html") || url.pathname.endsWith(".html") || url.pathname === "/" || url.pathname === "") {
      const headers = new Headers(res.headers);
      headers.set("Cache-Control", "no-cache, no-store, must-revalidate");
      headers.set("Pragma", "no-cache");
      headers.set("Expires", "0");
      return new Response(res.body, { status: res.status, headers });
    }
    return res;
  }
};
