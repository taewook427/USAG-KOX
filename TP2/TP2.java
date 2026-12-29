// test809c : USAG-KOX TP2
package com.example.main; // !! placeholder !!

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

public class TP2 {
    public static final int MAC_SHA3256 = 0x01;
    public static final int MAC_SHA3512 = 0x02;

    public static long TTL_TP2 = 7200; // 2hrs

    // Make order map starting from 1, max 255 orders
    public static Map<String, Integer> MkOrders(String[] orders) {
        if (orders == null) {
            throw new IllegalArgumentException("invalid orders");
        }
        Map<String, Integer> out = new HashMap<>();
        int count = 0;
        for (String r : orders) {
            if (r == null) {
                throw new IllegalArgumentException("invalid order name");
            }
            if (out.containsKey(r)) {
                throw new IllegalArgumentException("duplicated order " + r);
            }
            if (count == 255) {
                throw new IllegalArgumentException("max size 255 exceeded");
            }
            count++;
            out.put(r, count);
        }
        return out;
    }

    public int Mode;
    public byte[] Key; // masked

    private final Bencrypt worker = new Bencrypt();
    private Bencrypt.Masker mask;
    private Bencrypt.MacMaster mac;
    private int hashLen;

    private final Object lock = new Object();
    private Map<Long, Long> seen;
    private long[] queue;
    private int head;
    private int count;

    public TP2(int mode, byte[] key) {
        switch (mode) {
            case MAC_SHA3256:
                this.mac = new Bencrypt.MacMaster("sha3256");
                this.hashLen = 32;
                break;
            case MAC_SHA3512:
                this.mac = new Bencrypt.MacMaster("sha3512");
                this.hashLen = 64;
                break;
            default:
                throw new IllegalArgumentException("unsupported TP2 mode " + Integer.toHexString(mode));
        }
        if (key == null) {
            key = new byte[0]; // allowed, but not recommended
        }
        this.mask = Bencrypt.Masker.GetMasker();
        this.Key = this.mask.XOR(key); // masked
        this.Mode = mode;
        this.seen = new HashMap<>();
        this.queue = new long[256];
        this.head = 0;
        this.count = 0;
    }

    // Signs data, not updates nonce map
    public byte[] Sign(int order, byte[] data) throws Exception {
        // check init validity, hash data
        if (this.Mode == 0 || this.mask == null || this.mac == null) {
            throw new IllegalStateException("TP2 not initialized");
        }
        if (order < 0 || order > 255) {
            throw new IllegalArgumentException("invalid order");
        }
        if (data == null) {
            data = new byte[0];
        }
        byte[] dataHash = this.mac.Hash(data);

        // format [mode 1B][order 1B][random 6B][time 8B][hash][hmac]
        byte[] out = new byte[16 + this.hashLen + this.hashLen];
        out[0] = (byte) this.Mode;
        out[1] = (byte) order;
        System.arraycopy(this.worker.Random(6), 0, out, 2, 6);
        long ts = System.currentTimeMillis() / 1000L;
        ByteBuffer.wrap(out, 8, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(ts);
        System.arraycopy(dataHash, 0, out, 16, this.hashLen);

        byte[] key = this.mask.XOR(this.Key);
        byte[] sig;
        try {
            sig = this.mac.HMAC(key, Arrays.copyOf(out, 16 + this.hashLen));
        } finally {
            Bencrypt.Clear(key);
        }
        System.arraycopy(sig, 0, out, 16 + this.hashLen, this.hashLen);
        return out;
    }

    // Verifies mac, updates nonce map
    public boolean Verify(int order, byte[] data, byte[] mac) throws Exception {
        // check init and format validity
        if (this.Mode == 0 || this.mask == null || this.mac == null) {
            throw new IllegalStateException("TP2 not initialized");
        }
        if (mac == null || mac.length != 16 + this.hashLen + this.hashLen) {
            throw new IllegalArgumentException("invalid mac format");
        }
        if (Byte.toUnsignedInt(mac[0]) != this.Mode || Byte.toUnsignedInt(mac[1]) != order) {
            throw new IllegalArgumentException("invalid mode or order");
        }

        // check TTL (abs diff)
        long now = System.currentTimeMillis() / 1000L;
        long ts = ByteBuffer.wrap(mac, 8, 8).order(ByteOrder.LITTLE_ENDIAN).getLong();
        if (ts < 0 || ts < now - TTL_TP2 || ts > now + TTL_TP2) {
            throw new SecurityException("mac expired");
        }

        // make and check nonce ([time%64k 2B][random 6B])
        long nonce = 0;
        for (int i = 0; i < 8; i++) {
            nonce |= (mac[ (i+6)%8+2 ] & 0xFFL) << (i * 8);
        }
        long cutoff = now - TTL_TP2;
        synchronized (this.lock) {
            while (this.count > 0 && this.seen.get(this.queue[this.head]) < cutoff) {
                this.seen.remove(this.queue[this.head]);
                this.head = (this.head + 1) % this.queue.length;
                this.count--;
            }
            if (this.count == 0) {
                this.head = 0;
            }
            if (this.seen.containsKey(nonce)) {
                throw new SecurityException("replayed nonce");
            }
        }

        // HMAC verification
        byte[] key = this.mask.XOR(this.Key);
        byte[] expMAC;
        try {
            expMAC = this.mac.HMAC(key, Arrays.copyOf(mac, 16 + this.hashLen));
        } finally {
            Bencrypt.Clear(key);
        }
        byte[] gotMAC = Arrays.copyOfRange(mac, 16 + this.hashLen, mac.length);
        if (!MessageDigest.isEqual(gotMAC, expMAC)) {
            throw new SecurityException("authentication failed");
        }

        // data hash check
        if (data == null) {
            data = new byte[0];
        }
        byte[] dataHash = this.mac.Hash(data);
        byte[] gotHash = Arrays.copyOfRange(mac, 16, 16 + this.hashLen);
        if (!MessageDigest.isEqual(gotHash, dataHash)) {
            throw new SecurityException("authentication failed");
        }

        // register nonce, rare nonce race is valid
        synchronized (this.lock) {
            if (!this.seen.containsKey(nonce)) {
                if (this.count == this.queue.length) {
                    long[] newQ = new long[this.queue.length * 2];
                    int tailLen = this.queue.length - this.head;
                    System.arraycopy(this.queue, this.head, newQ, 0, tailLen);
                    System.arraycopy(this.queue, 0, newQ, tailLen, this.head);
                    this.queue = newQ;
                    this.head = 0;
                }
                this.queue[(this.head + this.count) % this.queue.length] = nonce;
                this.count++;
                this.seen.put(nonce, ts);
            }
        }
        return true;
    }
}