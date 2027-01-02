/*
* structure:
*   lib/bclib.jar, Bencrypt.java, TP3.java, test.java
* windows:
*   javac -cp ".;lib/*" Bencrypt.java TP3.java test.java
*   java -cp ".;lib/*" test
* mac/linux:
*   javac -cp ".:lib/*" Bencrypt.java TP3.java test.java
*   java -cp ".:lib/*" test
*/
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class test {
    private static final byte[] SECRET = "1234".getBytes(StandardCharsets.UTF_8);
    private static final int[] PORTS = {8081, 8082};
    private static final boolean[] VERIFY = {true, false};

    private static byte[] readAll(InputStream in) throws IOException {
        if (in == null) {
            return new byte[0];
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) {
            if (n > 0) {
                out.write(buf, 0, n);
            }
        }
        return out.toByteArray();
    }

    private static byte[] httpPost(String url, byte[] data) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) URI.create(url).toURL().openConnection();
        conn.setRequestMethod("POST");
        conn.setConnectTimeout(10000);
        conn.setReadTimeout(60000);
        conn.setDoOutput(true);
        conn.setRequestProperty("Content-Type", "application/octet-stream");
        conn.setFixedLengthStreamingMode(data.length);

        try {
            try (OutputStream out = conn.getOutputStream()) {
                out.write(data);
            }
            int status = conn.getResponseCode();
            InputStream in = status >= 200 && status < 300 ? conn.getInputStream() : conn.getErrorStream();
            byte[] resp;
            try {
                resp = readAll(in);
            } finally {
                if (in != null) {
                    in.close();
                }
            }
            if (status != HttpURLConnection.HTTP_OK) {
                String message = new String(resp, StandardCharsets.UTF_8);
                throw new IOException("POST " + url + " failed (HTTP " + status + "): " + message);
            }
            return resp;
        } finally {
            conn.disconnect();
        }
    }

    private static void runClient(int port, boolean verify) throws Exception {
        String tag = "[CLI 127.0.0.1:" + port + " verify=" + verify + "]";
        String baseURL = "http://127.0.0.1:" + port;
        System.out.println("\n" + tag + " start");

        // 1. Request M1
        byte[] m1Resp = httpPost(baseURL + "/m1", new byte[0]);
        if (m1Resp.length < 4) {
            throw new IOException(tag + " /m1 response too short: " + m1Resp.length);
        }
        long m1Length = Integer.toUnsignedLong(ByteBuffer.wrap(m1Resp, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt());
        if (m1Length > m1Resp.length - 4L) {
            throw new IOException(tag + " invalid M1 length: " + m1Length + " (response body=" + (m1Resp.length - 4) + ")");
        }
        int m1End = 4 + (int) m1Length;
        byte[] m1 = Arrays.copyOfRange(m1Resp, 4, m1End);
        byte[] sign = Arrays.copyOfRange(m1Resp, m1End, m1Resp.length);

        // 2. HandshakeM1 -> send M2
        TP3.TP3Client client = new TP3.TP3Client();
        byte[] m2 = client.HandshakeM1(m1, sign, verify ? SECRET : null, verify);
        byte[] m3 = httpPost(baseURL + "/m2", m2);

        // 3. HandshakeM3
        client.HandshakeM3(m3);
        if (client.Status != TP3.STAGE_M3SENT) {
            throw new IllegalStateException(tag + " unexpected stage: " + client.Status);
        }

        // 4. Echo tests
        byte[] small = "hello TP3".getBytes(StandardCharsets.UTF_8);
        byte[] large = new byte[4 * 1024 * 1024];
        Arrays.fill(large, (byte) 'A');
        byte[][] payloads = {new byte[0], small, large};

        for (int i = 0; i < payloads.length; i++) {
            byte[] encReq = client.Encrypt(payloads[i]);
            byte[] encResp = httpPost(baseURL + "/echo", encReq);
            byte[] plain = client.Decrypt(encResp);
            if (!Arrays.equals(payloads[i], plain)) {
                throw new IOException(tag + " echo mismatch (sent=" + payloads[i].length + "B, received=" + plain.length + "B)");
            }
            System.out.println(tag + " ok (" + plain.length + "B)");
        }
        System.out.println(tag + " done (uid=" + Long.toUnsignedString(client.UID) + ")");
    }

    public static void main(String[] args) {
        int passed = 0;
        int failed = 0;
        for (int port : PORTS) { // Run sequentially for each port and verify
            for (boolean verify : VERIFY) {
                try {
                    runClient(port, verify);
                    passed++;
                } catch (Exception e) {
                    failed++;
                    System.out.println("ERROR: " + e.getMessage());
                }
            }
        }
        System.out.println("\nTP3 test finished: " + passed + " passed, " + failed + " failed");
    }
}