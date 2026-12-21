// test807a : USAG-KOX KeyStore
const BencryptURL = 'https://cdn.jsdelivr.net/gh/k-atusa/USAG-Lib@main/Bencrypt/Bencrypt.js';
const { Random, Clear, MacMaster, SymMaster } = await import(BencryptURL);

export const SECURE_MID   = 0x0002;
export const SECURE_HIGH  = 0x0003;

export const HMAC_SHA3256 = 0x0010;

export const SYM_GCM1     = 0x0100;

const PREFIX = "usagkox:";
const enc = new TextEncoder();

// ===== common helper =====
function escapeStr(raw) {
  if (typeof raw !== "string") throw new Error("invalid input");
  if (raw === "") return "%";
  return raw.replace(/[\x00-\x1f\x7f%:]/g, (c) =>
    "%" + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")
  );
}

function isValidCfg(cfg) {
  if (!Number.isInteger(cfg) || cfg < 0 || cfg > 0xffffffff) return false;
  switch (cfg & 0x000f) {
    case SECURE_MID: case SECURE_HIGH:
      break;
    default:
      return false;
  }
  switch (cfg & 0x00f0) {
    case HMAC_SHA3256:
      break;
    default:
      return false;
  }
  switch (cfg & 0x0f00) {
    case SYM_GCM1:
      break;
    default:
      return false;
  }
  return true;
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function b64ToBytes(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(str)) {
    throw new Error("invalid input");
  }
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ===== localStorage save format =====
class Record {
  constructor() {
    this.cfg = 0;
    this.rand = null;
    this.credId = null;
    this.data = null;
  }

  Load(service, user) {
    const raw = localStorage.getItem(PREFIX + escapeStr(service) + ":" + escapeStr(user));
    if (raw === null) throw new Error("record not found");

    // load record, check config
    let obj;
    try {
      obj = JSON.parse(raw);
    } catch {
      throw new Error("invalid record");
    }
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
      throw new Error("invalid record");
    }
    for (const k of Object.keys(obj)) {
      if (k !== "cfg" && k !== "rand" && k !== "credId" && k !== "data") {
        throw new Error("invalid record");
      }
    }
    if (!isValidCfg(obj.cfg)) throw new Error("invalid record");

    // decode base64
    this.cfg = obj.cfg;
    try {
      this.rand = obj.rand == null ? null : b64ToBytes(obj.rand);
      this.credId = obj.credId == null ? null : b64ToBytes(obj.credId);
      this.data = obj.data == null ? null : b64ToBytes(obj.data);
    } catch (e) {
      this.Clear();
      throw e;
    }
  }

  Save(service, user) {
    localStorage.setItem(
      PREFIX + escapeStr(service) + ":" + escapeStr(user),
      JSON.stringify({
        cfg: this.cfg,
        rand: this.rand === null ? null : bytesToB64(this.rand),
        credId: this.credId === null ? null : bytesToB64(this.credId),
        data: this.data === null ? null : bytesToB64(this.data),
      })
    );
  }

  async Encrypt(service, pskey, secret) {
    let key = pskey;
    try {
      switch (this.cfg & 0x00f0) {
        case HMAC_SHA3256:
          key = new MacMaster("sha3256").HMAC(key, enc.encode("webauthn-prf:" + service));
          break;
        default:
          throw new Error("invalid security config");
      }
      switch (this.cfg & 0x0f00) {
        case SYM_GCM1:
          this.data = await new SymMaster("gcm1", key).EnBin(secret);
          break;
        default:
          throw new Error("invalid security config");
      }
    } finally {
      if (key !== pskey) Clear(key);
    }
  }

  async Decrypt(service, pskey) {
    let key = pskey;
    try {
      switch (this.cfg & 0x00f0) {
        case HMAC_SHA3256:
          key = new MacMaster("sha3256").HMAC(key, enc.encode("webauthn-prf:" + service));
          break;
        default:
          throw new Error("invalid security config");
      }
      switch (this.cfg & 0x0f00) {
        case SYM_GCM1:
          return await new SymMaster("gcm1", key).DeBin(this.data ?? new Uint8Array(0));
        default:
          throw new Error("invalid security config");
      }
    } finally {
      if (key !== pskey) Clear(key);
    }
  }

  Clear() {
    this.cfg = 0;
    Clear(this.rand);
    Clear(this.credId);
    Clear(this.data);
    this.rand = null;
    this.credId = null;
    this.data = null;
  }
}

// ===== main functions =====
export async function Set(lvl, service, user, secret, create = true, timeout = 120) {
  if (!isValidCfg(lvl)) throw new Error("invalid security config");
  if (typeof secret !== "string" && !(secret instanceof Uint8Array)) {
    throw new Error("invalid secret type");
  }

  // make secret bytes and record
  const secretBytes = typeof secret === "string" ? enc.encode(secret) : new Uint8Array(secret);
  const rec = new Record();
  rec.cfg = lvl;
  let pskey = null;

  try {
    switch (lvl & 0x000f) {
      case SECURE_MID: case SECURE_HIGH: {
        const uv = (lvl & 0x000f) === SECURE_HIGH ? "required" : "discouraged";
        rec.rand = Random(32);
        const res = await runWebAuthn(create ? "set" : "get", uv, service, user, rec.rand, null, timeout);
        pskey = res.prf;
        rec.credId = res.credId;
        await rec.Encrypt(service, pskey, secretBytes);
        rec.Save(service, user);
        return;
      }
      default:
        throw new Error("invalid security level");
    }
  } finally {
    Clear(secretBytes);
    Clear(pskey);
    rec.Clear();
  }
}

export async function Get(service, user, timeout = 120) {
  const rec = new Record();
  let pskey = null;

  try {
    rec.Load(service, user);
    switch (rec.cfg & 0x000f) {
      case SECURE_MID: case SECURE_HIGH: {
        if (!rec.rand || rec.rand.length === 0) throw new Error("invalid record");
        const uv = (rec.cfg & 0x000f) === SECURE_HIGH ? "required" : "discouraged";
        const res = await runWebAuthn("get", uv, service, user, rec.rand, rec.credId, timeout);
        pskey = res.prf;
        return await rec.Decrypt(service, pskey);
      }
      default:
        throw new Error("invalid security level");
    }
  } finally {
    Clear(pskey);
    rec.Clear();
  }
}

export function Delete(service, user) {
  const key = PREFIX + escapeStr(service) + ":" + escapeStr(user);
  if (localStorage.getItem(key) === null) throw new Error("record not found");
  localStorage.removeItem(key);
}

export function Rename(service, oldUser, newUser) {
  const escSvc = escapeStr(service);
  const oldKey = PREFIX + escSvc + ":" + escapeStr(oldUser);
  const newKey = PREFIX + escSvc + ":" + escapeStr(newUser);
  const raw = localStorage.getItem(oldKey);
  if (raw === null) throw new Error("record not found");
  if (oldKey === newKey) return;
  if (localStorage.getItem(newKey) !== null) throw new Error("target user already exists");
  localStorage.setItem(newKey, raw);
  localStorage.removeItem(oldKey);
}

// ===== WebAuthn bridge =====
async function runWebAuthn(mode, uv, service, user, rand, credId, timeout = 120) {
  if (!Number.isInteger(timeout) || timeout <= 0) throw new Error("invalid timeout");
  if (!globalThis.isSecureContext || !globalThis.PublicKeyCredential || !navigator.credentials) {
    throw new Error("WebAuthn is not supported in this browser");
  }

  // prepare values
  const escSvc = escapeStr(service);
  const escUser = escapeStr(user);
  const rpId = location.hostname;
  const timeoutMs = timeout * 1000;

  const svcBytes = enc.encode(escSvc);
  const salt = new Uint8Array(svcBytes.length + 1 + rand.length);
  salt.set(svcBytes, 0);
  salt[svcBytes.length] = 0x3a;
  salt.set(rand, svcBytes.length + 1);

  // convert into Uint8Array
  const toBytes = (b) => {
    if (b instanceof ArrayBuffer) return new Uint8Array(b.slice(0));
    if (ArrayBuffer.isView(b)) return new Uint8Array(b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength));
    return null;
  };

  // extract PRF, CredID
  const extract = (prfBuf, rawId) => {
    const prf = toBytes(prfBuf);
    const id = toBytes(rawId);
    if (!prf || prf.length !== 32) throw new Error("invalid PRF");
    if (!id || id.length === 0 || id.length > 1024) throw new Error("invalid CredID");
    return { prf, credId: id };
  };

  // derive key
  const getAndEval = async (allowCredentials) => {
    const challenge = Random(32);
    try {
      const pk = {
        rpId,
        challenge,
        userVerification: uv,
        timeout: timeoutMs,
        extensions: { prf: { eval: { first: salt } } },
      };
      if (allowCredentials) pk.allowCredentials = allowCredentials;
      const cred = await navigator.credentials.get({ publicKey: pk });
      if (!cred) throw new Error("authentication cancelled");
      const prf = cred.getClientExtensionResults()?.prf?.results?.first;
      if (!prf) throw new Error("authenticator did not return WebAuthn PRF output");
      return extract(prf, cred.rawId);
    } finally {
      Clear(challenge);
    }
  };

  try { // set new passkey
    if (mode === "set") {
      const challenge = Random(32);
      const userId = Random(32);
      try {
        const cred = await navigator.credentials.create({
          publicKey: {
            rp: { name: "USAG-KOX-KeyStore", id: rpId },
            user: { id: userId, name: `${escSvc}:${escUser}`, displayName: `${service} (${user})` },
            challenge,
            pubKeyCredParams: [
              { type: "public-key", alg: -7 },
              { type: "public-key", alg: -8 },
              { type: "public-key", alg: -257 },
            ],
            authenticatorSelection: {
              residentKey: "required",
              requireResidentKey: true,
              userVerification: uv,
            },
            timeout: timeoutMs,
            extensions: { prf: { eval: { first: salt } } },
          },
        });
        if (!cred) throw new Error("credential creation cancelled");
        const prf = cred.getClientExtensionResults()?.prf;
        if (prf?.results?.first) return extract(prf.results.first, cred.rawId);
        if (!prf?.enabled) throw new Error("authenticator does not support WebAuthn PRF");
        return await getAndEval([{ type: "public-key", id: cred.rawId }]);
      } finally {
        Clear(challenge);
        Clear(userId);
      }
    }
    return await getAndEval(credId?.length ? [{ type: "public-key", id: credId }] : null); // get passkey
  } finally {
    Clear(salt);
  }
}