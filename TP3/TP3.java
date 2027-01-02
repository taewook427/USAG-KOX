// test811c : USAG-KOX TP3
package com.example.main; // !! placeholder !!

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.Arrays;

public class TP3 {
    // MAC Function Mode
    public static final int MAC_SHA3256 = 0x01;
    public static final int MAC_SHA3512 = 0x02;

    // Hash Function Mode
    public static final int HASH_SHA3 = 0x10;
    public static final int HASH_ARG2_LOW = 0x20;
    public static final int HASH_ARG2_ST = 0x30;

    // Symmetric Encryption Mode
    public static final int SYM_GCM1 = 0x100;
    public static final int SYM_GCMX1 = 0x200;

    // Asymmetric Encryption Mode
    public static final int ASYM_ECC1 = 0x1000;
    public static final int ASYM_PQC1 = 0x2000;

    // Status
    public static final int STAGE_NONE = 0;
    public static final int STAGE_STARTED = 1;
    public static final int STAGE_M1SENT = 2;
    public static final int STAGE_M2SENT = 3;
    public static final int STAGE_M3SENT = 4;
    public static final int STAGE_ERROR = -1;

    public static long TTL_TP3 = 7200; // 2hrs

    // ========== Helper Functions ==========
    // hashmac, pwhash, sym, asym
    private static String[] getAlgoName(int mode) {
        String[] out = {"", "", "", ""};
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

    // returns Hash, HMAC size
    private static int getAlgoSize(int mode) {
        switch (mode & 0x000F) {
            case MAC_SHA3256:
                return 32;
            case MAC_SHA3512:
                return 64;
            default:
                return 0;
        }
    }

    private static long decodeLE8(byte[] data, int offset) {
        return ByteBuffer.wrap(data, offset, 8).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private static void encodeLE8(byte[] data, int offset, long value) {
        ByteBuffer.wrap(data, offset, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(value);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    // ========== TP3 Session ==========
    public static class TP3Session {
        public long Svr2Cli;
        public long Cli2Svr;
        public byte[] MasterKey; // masked

        private Bencrypt.Masker mask;
        private long lastUsed;
        private final Object lock = new Object();

        // set master secret of session
        public TP3Session(byte[] mkey) {
            if (mkey == null || mkey.length != 64) {
                throw new IllegalArgumentException("invalid master key");
            }
            synchronized (this.lock) {
                this.Svr2Cli = 0;
                this.Cli2Svr = 0;
                this.lastUsed = System.currentTimeMillis() / 1000L;
                this.mask = Bencrypt.Masker.GetMasker();
                Bencrypt.Clear(this.MasterKey);
                this.MasterKey = this.mask.XOR(mkey);
            }
        }

        private byte[][] genkey(Bencrypt.MacMaster macm, byte dir, byte[] ts, byte[] cnt) throws Exception {
            byte[] mkey;
            synchronized (this.lock) {
                if (this.mask == null || this.MasterKey == null || this.MasterKey.length == 0) {
                    throw new IllegalStateException("session not initialized");
                }
                mkey = this.mask.XOR(this.MasterKey);
            }

            // [dir][type][timestamp][counter][master-secret]
            byte[] src = new byte[18 + mkey.length];
            byte[] encKey = null;
            byte[] macKey = null;
            try {
                src[0] = dir;
                src[1] = 'K';
                System.arraycopy(ts, 0, src, 2, 8);
                System.arraycopy(cnt, 0, src, 2 + 8, 8);
                System.arraycopy(mkey, 0, src, 18, mkey.length);

                encKey = macm.Hash(src);
                if (encKey.length > 32) { // cut to 32B
                    byte[] temp = Arrays.copyOf(encKey, 32);
                    Bencrypt.Clear(encKey);
                    encKey = temp;
                }

                src[1] = 'S';
                macKey = macm.Hash(src);
                byte[][] out = {encKey, macKey};
                encKey = null;
                macKey = null;
                return out;

            } finally {
                Bencrypt.Clear(mkey);
                Bencrypt.Clear(src);
                Bencrypt.Clear(encKey);
                Bencrypt.Clear(macKey);
            }
        }

        // returns [UID 8B][time 8B][counter 8B][enc][hmac]
        public byte[] Encrypt(int mode, boolean svr2cli, long uid, byte[] data) throws Exception {
            String[] algos = getAlgoName(mode);
            if (algos[0].isEmpty() || algos[2].isEmpty()) {
                throw new IllegalArgumentException("invalid mode");
            }

            Bencrypt.MacMaster macm = new Bencrypt.MacMaster(algos[0]);
            byte[] encKey = null;
            byte[] macKey = null;
            try {
                byte[] timestamp = new byte[8];
                long now = System.currentTimeMillis() / 1000L;
                encodeLE8(timestamp, 0, now);

                // increment counter and update lastUsed
                byte[] counter = new byte[8];
                long counterValue;
                synchronized (this.lock) {
                    if (this.mask == null || this.MasterKey == null || this.MasterKey.length == 0) {
                        throw new IllegalStateException("session not initialized");
                    }
                    if (svr2cli) {
                        this.Svr2Cli++;
                        counterValue = this.Svr2Cli;
                    } else {
                        this.Cli2Svr++;
                        counterValue = this.Cli2Svr;
                    }
                    this.lastUsed = now;
                }
                encodeLE8(counter, 0, counterValue);

                // generate keys and encrypt
                byte dir = svr2cli ? (byte) 'S' : (byte) 'C';
                byte[][] keys = this.genkey(macm, dir, timestamp, counter);
                encKey = keys[0];
                macKey = keys[1];
                Bencrypt.SymMaster sm = new Bencrypt.SymMaster(algos[2], encKey);
                byte[] enc = sm.EnBin(data == null ? new byte[0] : data);
                byte[] mac = macm.HMAC(macKey, enc);

                // assemble output
                byte[] out = new byte[24 + enc.length + mac.length];
                encodeLE8(out, 0, uid);
                System.arraycopy(timestamp, 0, out, 8, 8);
                System.arraycopy(counter, 0, out, 8 + 8, 8);
                System.arraycopy(enc, 0, out, 24, enc.length);
                System.arraycopy(mac, 0, out, 24 + enc.length, mac.length);
                return out;
            } finally {
                Bencrypt.Clear(encKey);
                Bencrypt.Clear(macKey);
            }
        }

        // returns plain
        public byte[] Decrypt(int mode, boolean svr2cli, byte[] data) throws Exception {
            String[] algos = getAlgoName(mode);
            int macSize = getAlgoSize(mode);
            if (algos[0].isEmpty() || algos[2].isEmpty()) {
                throw new IllegalArgumentException("invalid mode");
            }
            if (data == null || data.length < 24 + macSize) {
                throw new IllegalArgumentException("packet too short");
            }

            // initialize fields
            Bencrypt.MacMaster macm = new Bencrypt.MacMaster(algos[0]);
            byte[] timestamp = Arrays.copyOfRange(data, 8, 8 + 8);
            byte[] counter = Arrays.copyOfRange(data, 8 + 8, 24);
            byte[] enc = Arrays.copyOfRange(data, 24, data.length - macSize);
            byte[] mac = Arrays.copyOfRange(data, data.length - macSize, data.length);
            byte[] encKey = null;
            byte[] macKey = null;
            byte[] plain = null;
            boolean ok = false;

            try {
                // check timestamp
                long now = System.currentTimeMillis() / 1000L;
                long ts = decodeLE8(timestamp, 0);
                if (ts < now - TTL_TP3 || ts > now + TTL_TP3) {
                    throw new SecurityException("packet timestamp expired");
                }
                long ctrMsg = decodeLE8(counter, 0);

                // check counter and session state
                synchronized (this.lock) {
                    if (this.mask == null || this.MasterKey == null || this.MasterKey.length == 0) {
                        throw new IllegalStateException("session not initialized");
                    }
                    long current = svr2cli ? this.Svr2Cli : this.Cli2Svr;
                    if (ctrMsg <= current) {
                        throw new SecurityException("packet counter expired");
                    }
                }

                // generate keys and verify MAC
                byte dir = svr2cli ? (byte) 'S' : (byte) 'C';
                byte[][] keys = this.genkey(macm, dir, timestamp, counter);
                encKey = keys[0];
                macKey = keys[1];
                if (!MessageDigest.isEqual(mac, macm.HMAC(macKey, enc))) {
                    throw new SecurityException("authentication failed");
                }
                Bencrypt.SymMaster sm = new Bencrypt.SymMaster(algos[2], encKey);
                plain = sm.DeBin(enc);

                // recheck before committing receive counter
                synchronized (this.lock) {
                    if (this.mask == null || this.MasterKey == null || this.MasterKey.length == 0) {
                        throw new IllegalStateException("session not initialized");
                    }
                    long current = svr2cli ? this.Svr2Cli : this.Cli2Svr;
                    if (ctrMsg <= current) {
                        throw new SecurityException("packet counter expired");
                    }
                    if (svr2cli) {
                        this.Svr2Cli = ctrMsg;
                    } else {
                        this.Cli2Svr = ctrMsg;
                    }
                    this.lastUsed = now;
                }

                ok = true;
                return plain;
            } finally {
                Bencrypt.Clear(encKey);
                Bencrypt.Clear(macKey);
                if (!ok) {
                    Bencrypt.Clear(plain);
                }
            }
        }
    }

    // ========== TP3 Client ==========
    public static class TP3Client {
        public int Status = STAGE_NONE;
        public int Mode;
        public long UID; // uint64 bit pattern
        public TP3Session Session;

        private final Object lock = new Object();
        private final Bencrypt worker = new Bencrypt();
        private Bencrypt.Masker mask;
        private Bencrypt.MacMaster macm;
        private Bencrypt.HashMaster hashm;
        private Bencrypt.AsymMaster asymm;
        private byte[] cliSecret; // masked
        private byte[] m1;
        private byte[] m2;

        // gets (M1, sign) from server, returns M2
        public byte[] HandshakeM1(byte[] m1, byte[] sign, byte[] secret, boolean verify) throws Exception {
            synchronized (this.lock) {
                if (this.Status != STAGE_NONE) {
                    throw new IllegalStateException("invalid stage");
                }
                this.Status = STAGE_STARTED;
                byte[] auth = null;
                byte[] cliPub = null;
                byte[] cliPriv = null;
                byte[] tempSecret = null;
                byte[] m2Plain = null;
                boolean ok = false;

                try {
                    // parse M1: [mode 2B][UID 8B][time 8B][salt 32B][svr-pub]
                    if (m1 == null || m1.length <= 50) {
                        throw new IllegalArgumentException("m1 too short");
                    }
                    byte[] m1Data = m1.clone();
                    this.Mode = Short.toUnsignedInt(ByteBuffer.wrap(m1Data, 0, 2).order(ByteOrder.LITTLE_ENDIAN).getShort());
                    this.UID = decodeLE8(m1Data, 2);
                    byte[] salt = Arrays.copyOfRange(m1Data, 18, 50);
                    byte[] svrPub = Arrays.copyOfRange(m1Data, 50, m1Data.length);

                    // validate mode and timestamp
                    String[] algos = getAlgoName(this.Mode);
                    int macSize = getAlgoSize(this.Mode);
                    if (algos[0].isEmpty() || algos[1].isEmpty() || algos[2].isEmpty() || algos[3].isEmpty()) {
                        throw new IllegalArgumentException("invalid mode");
                    }
                    long now = System.currentTimeMillis() / 1000L;
                    long ts = decodeLE8(m1Data, 10);
                    if (ts < now - TTL_TP3 || ts > now + TTL_TP3) {
                        throw new SecurityException("m1 expired");
                    }

                    // initialize crypto masters
                    this.mask = Bencrypt.Masker.GetMasker();
                    this.macm = new Bencrypt.MacMaster(algos[0]);
                    this.hashm = new Bencrypt.HashMaster(algos[1]);
                    this.asymm = new Bencrypt.AsymMaster(algos[3]);

                    // verify M1 signature with S
                    if (verify) {
                        if (sign == null || sign.length != macSize) {
                            throw new IllegalArgumentException("invalid signature size");
                        }
                        byte[][] derived = this.hashm.KDF(secret == null ? new byte[0] : secret, salt);
                        auth = derived[0];
                        Bencrypt.Clear(derived[1]);
                        if (!MessageDigest.isEqual(sign, this.macm.HMAC(auth, m1Data))) {
                            throw new SecurityException("authentication failed");
                        }
                    }

                    // load server public key, generate client keypair and pre-secret
                    Bencrypt.AsymMaster svrAsymm = new Bencrypt.AsymMaster(algos[3]);
                    svrAsymm.Loadkey(svrPub, null);
                    byte[][] keyPair = this.asymm.Genkey();
                    cliPub = keyPair[0];
                    cliPriv = keyPair[1];
                    tempSecret = this.worker.Random(32);
                    this.cliSecret = this.mask.XOR(tempSecret);

                    // build M2: [Hash(PM1)][UID 8B][time 8B][cli-ps 32B][cli-pub]
                    byte[] m1Hash = this.macm.Hash(m1Data);
                    byte[] tsNow = new byte[8];
                    encodeLE8(tsNow, 0, now);
                    m2Plain = new byte[macSize + 48 + cliPub.length];
                    int offset = 0;
                    System.arraycopy(m1Hash, 0, m2Plain, offset, m1Hash.length);
                    offset += m1Hash.length;
                    System.arraycopy(m1Data, 2, m2Plain, offset, 8);
                    offset += 8;
                    System.arraycopy(tsNow, 0, m2Plain, offset, 8);
                    offset += 8;
                    System.arraycopy(tempSecret, 0, m2Plain, offset, 32);
                    offset += 32;
                    System.arraycopy(cliPub, 0, m2Plain, offset, cliPub.length);

                    // encrypt M2 with server public key
                    byte[] em2 = svrAsymm.Encrypt(m2Plain);
                    this.m1 = m1Data;
                    this.m2 = em2.clone();
                    this.Status = STAGE_M2SENT;
                    ok = true;
                    return em2;

                } finally {
                    Bencrypt.Clear(auth);
                    Bencrypt.Clear(cliPriv);
                    Bencrypt.Clear(tempSecret);
                    Bencrypt.Clear(m2Plain);
                    if (!ok) {
                        this.Status = STAGE_ERROR;
                        Bencrypt.Clear(this.cliSecret);
                        this.cliSecret = null;
                        this.m1 = null;
                        this.m2 = null;
                        this.mask = null;
                        this.macm = null;
                        this.hashm = null;
                        this.asymm = null;
                    }
                }
            }
        }

        // gets M3 from server, establish session
        public void HandshakeM3(byte[] m3) throws Exception {
            synchronized (this.lock) {
                if (this.Status != STAGE_M2SENT) {
                    throw new IllegalStateException("invalid stage");
                }
                int macSize = getAlgoSize(this.Mode);
                if (macSize == 0 || this.mask == null || this.macm == null || this.asymm == null || this.cliSecret == null || this.m1 == null || this.m2 == null) {
                    throw new IllegalStateException("invalid handshake state");
                }

                // decrypt M3: [Hash(PM1|EM2)][time 8B][svr-ps 32B]
                byte[] plain = null;
                byte[] cliPs = null;
                byte[] mkey = null;
                try {
                    plain = this.asymm.Decrypt(m3);
                    if (plain == null || plain.length != macSize + 40) {
                        throw new IllegalArgumentException("invalid m3 size");
                    }

                    // validate timestamp and hash
                    long now = System.currentTimeMillis() / 1000L;
                    long ts = decodeLE8(plain, macSize);
                    if (ts < now - TTL_TP3 || ts > now + TTL_TP3) {
                        throw new SecurityException("m3 expired");
                    }
                    byte[] m12 = concat(this.m1, this.m2);
                    if (!MessageDigest.isEqual(Arrays.copyOfRange(plain, 0, macSize), this.macm.Hash(m12))) {
                        throw new SecurityException("authentication failed");
                    }

                    // build master-secret [svr-ps|cli-ps] and initialize session
                    cliPs = this.mask.XOR(this.cliSecret);
                    mkey = new byte[64];
                    System.arraycopy(plain, macSize + 8, mkey, 0, 32);
                    System.arraycopy(cliPs, 0, mkey, 32, 32);
                    this.Session = new TP3Session(mkey);

                    Bencrypt.Clear(this.cliSecret);
                    this.cliSecret = null;
                    this.m1 = null;
                    this.m2 = null;
                    this.macm = null;
                    this.hashm = null;
                    this.asymm = null;
                    this.Status = STAGE_M3SENT;
                } finally {
                    Bencrypt.Clear(plain);
                    Bencrypt.Clear(cliPs);
                    Bencrypt.Clear(mkey);
                }
            }
        }

        // returns encrypted session packet
        public byte[] Encrypt(byte[] data) throws Exception {
            TP3Session ses;
            int mode;
            long uid;
            synchronized (this.lock) {
                if (this.Status != STAGE_M3SENT || this.Session == null) {
                    throw new IllegalStateException("session not established");
                }
                ses = this.Session;
                mode = this.Mode;
                uid = this.UID;
            }
            return ses.Encrypt(mode, false, uid, data);
        }

        // returns decrypted session packet
        public byte[] Decrypt(byte[] data) throws Exception {
            TP3Session ses;
            int mode;
            long uid;
            synchronized (this.lock) {
                if (this.Status != STAGE_M3SENT || this.Session == null) {
                    throw new IllegalStateException("session not established");
                }
                ses = this.Session;
                mode = this.Mode;
                uid = this.UID;
            }
            if (data == null || data.length < 8 || decodeLE8(data, 0) != uid) {
                throw new SecurityException("invalid uid");
            }
            return ses.Decrypt(mode, true, data);
        }
    }
}