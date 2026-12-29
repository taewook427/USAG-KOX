/*
* structure:
*   lib/bclib.jar, Bencrypt.java, TP2.java, test.java
* windows:
*   javac -cp ".;lib/*" Bencrypt.java TP2.java test.java
*   java -cp ".;lib/*" test
* mac/linux:
*   javac -cp ".:lib/*" Bencrypt.java TP2.java test.java
*   java -cp ".:lib/*" test
*/
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;

public class test {
    private static long readTimeLE(byte[] mac) {
        return ByteBuffer.wrap(mac, 8, 8).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private static void writeTimeLE(byte[] mac, long ts) {
        ByteBuffer.wrap(mac, 8, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(ts);
    }

    public static void main(String[] args) {
        try {
            byte[] key = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
            int[] modes = {TP2.MAC_SHA3256, TP2.MAC_SHA3512};
            byte[] small = "hello TP2".getBytes(StandardCharsets.UTF_8);
            byte[] large = new byte[4 * 1024 * 1024];
            Arrays.fill(large, (byte) 'A');

            // MkOrders test
            String[] o1 = new String[]{"SELECT", "UPDATE", "DELETE"};
            Map<String, Integer> om = TP2.MkOrders(o1);
            for (String o2: o1) {
                System.out.println(o2 + ": " + om.get(o2));
            }

            for (int m : modes) {
                System.out.println("\nTest mode: " + Integer.toHexString(m));
                TP2 tp = new TP2(m, key);

                // Success 0: length 0 (with time check)
                long before = System.currentTimeMillis() / 1000L;
                byte[] mac0 = tp.Sign(0, null);
                long after = System.currentTimeMillis() / 1000L;
                long ts = readTimeLE(mac0);
                if (ts < before || ts > after) {
                    throw new RuntimeException("timestamp " + ts + " not in [" + before + ", " + after + "]");
                }
                boolean ok = tp.Verify(0, new byte[0], mac0);
                if (!ok) {
                    throw new RuntimeException("Verify(empty) got false");
                }
                System.out.println("Success 0 (empty): " + ok);

                // Success 1: length < 32
                byte[] mac1 = tp.Sign(0, small);
                ok = tp.Verify(0, small, mac1);
                if (!ok) {
                    throw new RuntimeException("Verify(small) got false");
                }
                System.out.println("Success 1 (small): " + ok);

                // Success 2: large payload (4 MiB)
                byte[] mac2 = tp.Sign(0, large);
                ok = tp.Verify(0, large, mac2);
                if (!ok) {
                    throw new RuntimeException("Verify(large) got false");
                }
                System.out.println("Success 2 (4 MiB): " + ok);

                // Fail 0: TTL expired
                byte[] mac3 = tp.Sign(0, small);
                byte[] temp = mac3.clone();
                writeTimeLE(temp, System.currentTimeMillis() / 1000L - TP2.TTL_TP2 - 1);
                byte[] expiredMac = temp;
                try {
                    tp.Verify(0, small, expiredMac);
                    System.out.println("expected fail (TTL expired)");
                } catch (Exception e) {
                    System.out.println("good fail (" + e.getMessage() + ")");
                }

                // Fail 1: corrupted MAC
                temp = mac3.clone();
                temp[temp.length - 1] ^= 0x01;
                byte[] badMac = temp;
                try {
                    tp.Verify(0, small, badMac);
                    System.out.println("expected fail (corrupted MAC)");
                } catch (Exception e) {
                    System.out.println("good fail (" + e.getMessage() + ")");
                }

                // Fail 2: corrupted data
                try {
                    tp.Verify(0, "hello_TP2".getBytes(StandardCharsets.UTF_8), mac3);
                    System.out.println("expected fail (corrupted data)");
                } catch (Exception e) {
                    System.out.println("good fail (" + e.getMessage() + ")");
                }

                // Fail 3: replay nonce
                try {
                    tp.Verify(0, small, mac1);
                    System.out.println("expected fail (replay nonce)");
                } catch (Exception e) {
                    System.out.println("good fail (" + e.getMessage() + ")");
                }
            }
        } catch (Exception e) {
            System.out.println("ERROR: " + e.getMessage());
            e.printStackTrace();
        }
    }
}