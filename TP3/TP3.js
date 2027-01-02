// test811a : USAG-KOX TP3
const BencryptURL = 'https://cdn.jsdelivr.net/gh/k-atusa/USAG-Lib@main/Bencrypt/Bencrypt.js';
const {Random, Clear, Masker, MacMaster, HashMaster, SymMaster, AsymMaster} = await import(BencryptURL);

// ===== TP3 constants =====
export const MAC_SHA3256 = 0x1;
export const MAC_SHA3512 = 0x2;

export const HASH_SHA3 = 0x10;
export const HASH_ARG2_LOW = 0x20;
export const HASH_ARG2_ST = 0x30;

export const SYM_GCM1 = 0x100;
export const SYM_GCMX1 = 0x200;

export const ASYM_ECC1 = 0x1000;
export const ASYM_PQC1 = 0x2000;

export const STAGE_NONE = 0;
export const STAGE_STARTED = 1;
export const STAGE_M1SENT = 2;
export const STAGE_M2SENT = 3;
export const STAGE_M3SENT = 4;
export const STAGE_ERROR = -1;

export const TTL_TP3 = 7200; // 2hrs
const enc = new TextEncoder();

// Normalize input data to Uint8Array
function toBytes(data) {
    if (data == null) return new Uint8Array(0);
    if (typeof data === "string") return enc.encode(data);
    if (data instanceof Uint8Array) return data;
    throw new Error("invalid input");
}

// Concatenate Uint8Arrays
function concat(arrays) {
    let totalLength = 0;
    for (const arr of arrays) totalLength += arr.length;
    const result = new Uint8Array(totalLength);
    let offset = 0;
    for (const arr of arrays) {
        result.set(arr, offset);
        offset += arr.length;
    }
    return result;
}

// Constant-time byte slice comparison
function constEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
}

// Encode uint64 as 8B LE
function encodeLE8(value) {
    if (!Number.isSafeInteger(value) || value < 0) {
        throw new Error("invalid uint64 number");
    }
    const out = new Uint8Array(8);
    const view = new DataView(out.buffer);
    view.setUint32(0, value % 0x100000000, true);
    view.setUint32(4, Math.floor(value / 0x100000000), true);
    return out;
}

// Decode 8B LE to uint64
function decodeLE8(data) {
    if (!(data instanceof Uint8Array) || data.length !== 8) {
        throw new Error("invalid uint64 data");
    }
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const lo = view.getUint32(0, true);
    const hi = view.getUint32(4, true);
    const value = hi * 0x100000000 + lo;
    if (!Number.isSafeInteger(value)) {
        throw new Error("number exceeds JS safe integer range");
    }
    return value;
}

// hashmac, pwhash, sym, asym
function getAlgoName(mode) {
    const out = ["", "", "", ""];
    switch (mode & 0x000F) {
        case MAC_SHA3256:
            out[0] = "sha3256";
            break;
        case MAC_SHA3512:
            out[0] = "sha3512";
            break;
    }
    switch (mode & 0x00F0) {
        case HASH_SHA3:
            out[1] = "sha3";
            break;
        case HASH_ARG2_LOW:
            out[1] = "arg2low";
            break;
        case HASH_ARG2_ST:
            out[1] = "arg2st";
            break;
    }
    switch (mode & 0x0F00) {
        case SYM_GCM1:
            out[2] = "gcm1";
            break;
        case SYM_GCMX1:
            out[2] = "gcmx1";
            break;
    }
    switch (mode & 0xF000) {
        case ASYM_ECC1:
            out[3] = "ecc1";
            break;
        case ASYM_PQC1:
            out[3] = "pqc1";
            break;
    }
    return out;
}

// returns hmac sign size
function getAlgoSize(mode) {
    switch (mode & 0x000F) {
        case MAC_SHA3256:
            return 32;
        case MAC_SHA3512:
            return 64;
    }
    return 0;
}

class TP3Session {
    constructor(mkey) {
        if (!(mkey instanceof Uint8Array) || mkey.length !== 64) {
            throw new Error("invalid master secret");
        }
        this.Svr2Cli = 0;
        this.Cli2Svr = 0;
        this.mask = new Masker();
        this.MasterKey = this.mask.XOR(mkey); // masked
    }

    genkey(macm, dir, timestamp, counter) {
        // unmask masterkey
        if (!this.mask || !this.MasterKey || this.MasterKey.length === 0) {
            throw new Error("session not initialized");
        }
        const mkey = this.mask.XOR(this.MasterKey);
        const src = new Uint8Array(18 + mkey.length);
        src[0] = dir;
        src[1] = 0x4B;
        src.set(timestamp, 2);
        src.set(counter, 10);
        src.set(mkey, 18);

        let encFull = null;
        let encKey = null;
        let macKey = null;
        try {
            // generate encryption key
            encFull = macm.Hash(src);
            encKey = encFull.slice(0, 32);
            Clear(encFull);
            encFull = null;

            // generate HMAC key
            src[1] = 0x53;
            macKey = macm.Hash(src);
            return [encKey, macKey];
        } catch (e) {
            Clear(encKey);
            Clear(macKey);
            throw e;
        } finally {
            Clear(encFull);
            Clear(mkey);
            Clear(src);
        }
    }

    // returns [UID 8B][time 8B][counter 8B][enc][hmac]
    async Encrypt(mode, svr2cli, uid, data) {
        // init MacMaster, counter
        const algos = getAlgoName(mode);
        if (algos[0] === "" || algos[2] === "") {
            throw new Error("invalid mode");
        }
        if (!(uid instanceof Uint8Array) || uid.length !== 8) {
            throw new Error("invalid uid");
        }
        const macm = new MacMaster(algos[0]);
        const dir = svr2cli ? 0x53 : 0x43;
        const ctrName = svr2cli ? "Svr2Cli" : "Cli2Svr";

        // get timestamp, counter
        if (!this.mask || !this.MasterKey || this.MasterKey.length === 0) {
            throw new Error("session not initialized");
        }
        const now = Math.floor(Date.now() / 1000);
        const timestamp = encodeLE8(now);
        this[ctrName] = this[ctrName] + 1;
        const counter = encodeLE8(this[ctrName]);
        let encKey = null;
        let macKey = null;
        let symm = null;

        try {
            // generate keys, encrypt and sign
            [encKey, macKey] = this.genkey(macm, dir, timestamp, counter);
            symm = new SymMaster(algos[2], encKey);
            const encData = await symm.EnBin(toBytes(data));
            const mac = macm.HMAC(macKey, encData);

            // assemble output
            const out = new Uint8Array(24 + encData.length + mac.length);
            out.set(uid, 0);
            out.set(timestamp, 8);
            out.set(counter, 16);
            out.set(encData, 24);
            out.set(mac, 24 + encData.length);
            return out;
        } finally {
            Clear(encKey);
            Clear(macKey);
            if (symm) Clear(symm.key);
        }
    }

    // returns plain
    async Decrypt(mode, svr2cli, data) {
        // init MacMaster, counter
        const algos = getAlgoName(mode);
        const macSize = getAlgoSize(mode);
        if (algos[0] === "" || algos[2] === "") {
            throw new Error("invalid mode");
        }
        if (!(data instanceof Uint8Array) || data.length < 24 + 28 + macSize) {
            throw new Error("packet too short");
        }
        const macm = new MacMaster(algos[0]);
        const dir = svr2cli ? 0x53 : 0x43;
        const ctrName = svr2cli ? "Svr2Cli" : "Cli2Svr";

        // slice packet, check timestamp and counter
        const timestamp = data.subarray(8, 16);
        const counter = data.subarray(16, 24);
        const encData = data.subarray(24, data.length - macSize);
        const mac = data.subarray(data.length - macSize);
        const now = Math.floor(Date.now() / 1000);
        const ts = decodeLE8(timestamp);
        if (ts < now - TTL_TP3 || ts > now + TTL_TP3) {
            throw new Error("packet timestamp expired");
        }
        const ctrMsg = decodeLE8(counter);

        // check session and counter
        if (!this.mask || !this.MasterKey || this.MasterKey.length === 0) {
            throw new Error("session not initialized");
        }
        if (ctrMsg <= this[ctrName]) {
            throw new Error("packet counter expired");
        }
        let encKey = null;
        let macKey = null;
        let expMac = null;
        let symm = null;
        let plain = null;

        try {
            // generate keys, verify HMAC and decrypt
            [encKey, macKey] = this.genkey(macm, dir, timestamp, counter);
            expMac = macm.HMAC(macKey, encData);
            if (!constEqual(mac, expMac)) {
                throw new Error("authentication failed");
            }
            symm = new SymMaster(algos[2], encKey);
            plain = await symm.DeBin(encData);

            // update counter
            if (!this.mask || !this.MasterKey || this.MasterKey.length === 0) {
                Clear(plain);
                plain = null;
                throw new Error("session not initialized");
            }
            if (ctrMsg <= this[ctrName]) {
                Clear(plain);
                plain = null;
                throw new Error("packet counter expired");
            }
            this[ctrName] = ctrMsg;
            return plain;

        } finally {
            Clear(encKey);
            Clear(macKey);
            Clear(expMac);
            if (symm) Clear(symm.key);
        }
    }
}

export class TP3Client {
    constructor() {
        this.Status = STAGE_NONE;
        this.Mode = 0;
        this.UID = new Uint8Array(0);
        this.Session = null;

        this.cliSecret = null; // masked
        this.m1 = null;
        this.m2 = null;
        this.mask = null;
        this.macm = null;
        this.hashm = null;
        this.asymm = null;
    }

    // gets (M1, sign) from server, returns M2
    async HandshakeM1(m1, sign, secret, verify) {
        // check stage
        if (this.Status !== STAGE_NONE) {
            throw new Error("invalid stage");
        }
        this.Status = STAGE_STARTED;

        let auth = null;
        let userKey = null;
        let cliPriv = null;
        let temps = null;
        let m1Hash = null;
        let m2Plain = null;
        try {
            // parse M1: [mode 2B][UID 8B][time 8B][salt 32B][svr-pub]
            const m1Bytes = toBytes(m1);
            if (m1Bytes.length <= 50) {
                throw new Error("m1 too short");
            }
            const view = new DataView(m1Bytes.buffer, m1Bytes.byteOffset, m1Bytes.byteLength);
            this.Mode = view.getUint16(0, true);
            this.UID = m1Bytes.slice(2, 10);
            const timestamp = m1Bytes.subarray(10, 18);
            const salt = m1Bytes.subarray(18, 50);
            const svrPub = m1Bytes.subarray(50);

            // check mode
            const algos = getAlgoName(this.Mode);
            const macSize = getAlgoSize(this.Mode);
            if (algos[0] === "" || algos[1] === "" || algos[2] === "" || algos[3] === "") {
                throw new Error("invalid mode");
            }

            // check timestamp
            const now = Math.floor(Date.now() / 1000);
            const ts = decodeLE8(timestamp);
            if (ts < now - TTL_TP3 || ts > now + TTL_TP3) {
                throw new Error("m1 expired");
            }

            // init masters
            this.mask = new Masker();
            this.macm = new MacMaster(algos[0]);
            this.hashm = new HashMaster(algos[1]); // default hash and key size 32B
            this.asymm = new AsymMaster(algos[3]);

            // verify M1 signature with S
            if (verify) {
                const signBytes = toBytes(sign);
                if (signBytes.length !== macSize) {
                    throw new Error("invalid signature size");
                }
                [auth, userKey] = await this.hashm.KDF(toBytes(secret), salt);
                const expSign = this.macm.HMAC(auth, m1Bytes);
                const verified = constEqual(signBytes, expSign);
                Clear(expSign);
                if (!verified) {
                    throw new Error("authentication failed");
                }
            }

            // load server public key, generate client keypair and pre-secret
            const svrAsym = new AsymMaster(algos[3]);
            await svrAsym.Loadkey(svrPub, null);
            const [cliPub, privateKey] = await this.asymm.Genkey();
            cliPriv = privateKey;
            temps = Random(32);
            this.cliSecret = this.mask.XOR(temps);

            // build M2: [Hash(PM1)][UID 8B][time 8B][cli-ps 32B][cli-pub]
            m1Hash = this.macm.Hash(m1Bytes);
            const tsnow = encodeLE8(now);
            m2Plain = concat([m1Hash, this.UID, tsnow, temps, cliPub]);
            const em2 = await svrAsym.Encrypt(m2Plain);

            // save handshake status
            this.m1 = m1Bytes.slice();
            this.m2 = em2.slice();
            this.Status = STAGE_M2SENT;
            return em2;

        } catch (e) {
            this.Status = STAGE_ERROR;
            Clear(this.cliSecret);
            this.cliSecret = null;
            this.m1 = null;
            this.m2 = null;
            this.mask = null;
            this.macm = null;
            this.hashm = null;
            this.asymm = null;
            throw e;
        } finally {
            Clear(auth);
            Clear(userKey);
            Clear(cliPriv);
            Clear(temps);
            Clear(m1Hash);
            Clear(m2Plain);
        }
    }

    // gets M3 from server, establish session
    async HandshakeM3(m3) {
        // check stage and state
        if (this.Status !== STAGE_M2SENT) {
            throw new Error("invalid stage");
        }
        const macSize = getAlgoSize(this.Mode);
        if (macSize === 0 || !this.mask || !this.macm || !this.asymm || !this.cliSecret || !this.m1 || !this.m2) {
            throw new Error("invalid handshake state");
        }

        let plain = null;
        let m12 = null;
        let expHash = null;
        let cliPs = null;
        let mkey = null;
        try {
            // decrypt M3: [Hash(PM1|EM2)][time 8B][svr-ps 32B]
            plain = await this.asymm.Decrypt(toBytes(m3));
            if (plain.length !== macSize + 40) {
                throw new Error("invalid m3 size");
            }
            const m12Hash = plain.subarray(0, macSize);
            const timestamp = plain.subarray(macSize, macSize + 8);
            const svrPs = plain.subarray(macSize + 8, macSize + 40);

            // check timestamp
            const now = Math.floor(Date.now() / 1000);
            const ts = decodeLE8(timestamp);
            if (ts < now - TTL_TP3 || ts > now + TTL_TP3) {
                throw new Error("m3 expired");
            }

            // verify Hash(PM1|EM2)
            m12 = concat([this.m1, this.m2]);
            expHash = this.macm.Hash(m12);
            if (!constEqual(m12Hash, expHash)) {
                throw new Error("authentication failed");
            }

            // build master-secret [svr-ps|cli-ps] and init session
            cliPs = this.mask.XOR(this.cliSecret);
            mkey = new Uint8Array(64);
            mkey.set(svrPs, 0);
            mkey.set(cliPs, 32);
            const ses = new TP3Session(mkey);

            // update status and cleanup handshake data
            this.Session = ses;
            this.Status = STAGE_M3SENT;
            Clear(this.cliSecret);
            this.cliSecret = null;
            this.m1 = null;
            this.m2 = null;
            this.macm = null;
            this.hashm = null;
            this.asymm = null;
            
        } finally {
            Clear(plain);
            Clear(m12);
            Clear(expHash);
            Clear(cliPs);
            Clear(mkey);
        }
    }

    // returns encrypted session packet
    async Encrypt(data) {
        if (this.Status !== STAGE_M3SENT || !this.Session) {
            throw new Error("session not established");
        }
        return await this.Session.Encrypt(this.Mode, false, this.UID, data);
    }

    // returns decrypted session packet
    async Decrypt(data) {
        if (this.Status !== STAGE_M3SENT || !this.Session) {
            throw new Error("session not established");
        }
        if (!(data instanceof Uint8Array) || data.length < 8 ||
            !constEqual(data.subarray(0, 8), this.UID)) {
            throw new Error("invalid uid");
        }
        return await this.Session.Decrypt(this.Mode, true, data);
    }
}
