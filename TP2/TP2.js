// test809a : USAG-KOX TP2
const BencryptURL = 'https://cdn.jsdelivr.net/gh/k-atusa/USAG-Lib@main/Bencrypt/Bencrypt.js';
const {Random, Clear, Masker, MacMaster} = await import(BencryptURL);

export const MAC_SHA3256 = 0x01;
export const MAC_SHA3512 = 0x02;

export const TTL_TP2 = 7200; // 2hrs
const enc = new TextEncoder();

// Normalize input data to Uint8Array
function toBytes(data) {
    if (data == null) return new Uint8Array(0);
    if (typeof data === "string") return enc.encode(data);
    if (data instanceof Uint8Array) return data;
    throw new Error("invalid input");
}

// Constant-time byte slice comparison
function constEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
}

// Encode [time%64k 2B][random 6B] as 16-char lowercase ASCII hex key
function makeNonce(mac) {
    let s = "";
    for (let i = 8; i < 10; i++) s += mac[i].toString(16).padStart(2, "0");
    for (let i = 2; i < 8; i++) s += mac[i].toString(16).padStart(2, "0");
    return s;
}

// Make order map starting from 1, max 255 orders
export function MkOrders(orders) {
    if (!Array.isArray(orders)) {
        throw new Error("invalid orders");
    }
    const out = Object.create(null);
    let count = 0;
    for (const r of orders) {
        if (typeof r !== "string") {
            throw new Error("invalid order name");
        }
        if (r in out) {
            throw new Error(`duplicated order ${r}`);
        }
        if (count === 255) {
            throw new Error("max size 255 exceeded");
        }
        count++;
        out[r] = count;
    }
    return out;
}

export class TP2 {
    constructor(mode, key) {
        switch (mode) {
            case MAC_SHA3256:
                this.mac = new MacMaster("sha3256");
                this.hashLen = 32;
                break;
            case MAC_SHA3512:
                this.mac = new MacMaster("sha3512");
                this.hashLen = 64;
                break;
            default:
                throw new Error(`unsupported TP2 mode ${mode}`);
        }
        if (key == null) {
            key = new Uint8Array(0); // allowed, but not recommended
        } else if (!(key instanceof Uint8Array)) {
            throw new Error("invalid key");
        }
        this.mask = new Masker();
        this.Key = this.mask.XOR(key); // masked
        this.Mode = mode;
        this.seen = new Map();
        this.queue = new Array(256);
        this.head = 0;
        this.count = 0;
    }

    // Signs data, not updates nonce map
    async Sign(order, data) {
        // check init validity, hash data
        if (!this.Mode || !this.mask || !this.mac) {
            throw new Error("TP2 not initialized");
        }
        if (!Number.isInteger(order) || order < 0 || order > 255) {
            throw new Error("invalid order");
        }
        const dataHash = this.mac.Hash(toBytes(data));

        // format [mode 1B][order 1B][random 6B][time 8B][hash][hmac]
        const out = new Uint8Array(16 + this.hashLen + this.hashLen);
        out[0] = this.Mode;
        out[1] = order;
        out.set(Random(6), 2);
        const ts = Math.floor(Date.now() / 1000);
        const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
        view.setUint32(8, ts % 0x100000000, true);
        view.setUint32(12, Math.floor(ts / 0x100000000), true);
        out.set(dataHash, 16);

        const key = this.mask.XOR(this.Key);
        let sig;
        try {
            sig = this.mac.HMAC(key, out.subarray(0, 16 + this.hashLen));
        } finally {
            Clear(key);
        }
        out.set(sig, 16 + this.hashLen);
        return out;
    }

    // Verifies mac, updates nonce map
    async Verify(order, data, mac) {
        // check init and format validity
        if (!this.Mode || !this.mask || !this.mac) {
            throw new Error("TP2 not initialized");
        }
        if (!(mac instanceof Uint8Array) || mac.length !== 16 + this.hashLen + this.hashLen) {
            throw new Error("invalid mac format");
        }
        if (!Number.isInteger(order) || mac[0] !== this.Mode || mac[1] !== order) {
            throw new Error("invalid mode or order");
        }

        // check TTL (abs diff)
        const now = Math.floor(Date.now() / 1000);
        const view = new DataView(mac.buffer, mac.byteOffset, mac.byteLength);
        const lo = view.getUint32(8, true);
        const hi = view.getUint32(12, true);
        if (hi > 0x001fffff) { // js number int limit
            throw new Error("mac expired");
        }
        const ts = hi * 0x100000000 + lo;
        if (ts < now - TTL_TP2 || ts > now + TTL_TP2) {
            throw new Error("mac expired");
        }

        // make and check nonce
        const nonce = makeNonce(mac);
        const cutoff = now - TTL_TP2;
        while (this.count > 0 && this.seen.get(this.queue[this.head]) < cutoff) {
            this.seen.delete(this.queue[this.head]);
            this.queue[this.head] = undefined;
            this.head = (this.head + 1) % this.queue.length;
            this.count--;
        }
        if (this.count === 0) {
            this.head = 0;
        }
        if (this.seen.has(nonce)) {
            throw new Error("replayed nonce");
        }

        // HMAC verification
        const key = this.mask.XOR(this.Key);
        let expMAC;
        try {
            expMAC = this.mac.HMAC(key, mac.subarray(0, 16 + this.hashLen));
        } finally {
            Clear(key);
        }
        if (!constEqual(mac.subarray(16 + this.hashLen), expMAC)) {
            throw new Error("authentication failed");
        }

        // data hash check
        const dataHash = this.mac.Hash(toBytes(data));
        if (!constEqual(mac.subarray(16, 16 + this.hashLen), dataHash)) {
            throw new Error("authentication failed");
        }

        // register nonce
        if (!this.seen.has(nonce)) {
            if (this.count === this.queue.length) {
                const newQ = new Array(this.queue.length * 2);
                const tailLen = this.queue.length - this.head;
                for (let i = 0; i < tailLen; i++) newQ[i] = this.queue[this.head + i];
                for (let i = 0; i < this.head; i++) newQ[tailLen + i] = this.queue[i];
                this.queue = newQ;
                this.head = 0;
            }
            this.queue[(this.head + this.count) % this.queue.length] = nonce;
            this.count++;
            this.seen.set(nonce, ts);
        }
        return true;
    }
}