package falcon;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The conformance vectors of the Lean model (vectors/formal, see vectors/README.md): every verdict of the
 * Falcon-512 and Falcon-1024 files. An error (FalconException) is a rejection.
 */
class FormalTest {
    static byte[] field(String text) {
        return text.equals("-") ? new byte[0] : HexFormat.of().parseHex(text);
    }

    static HashId hashId(String code) {
        int value = Integer.parseInt(code, 16);
        for (HashId id : HashId.values()) {
            if (id.code() == value) return id;
        }
        throw new AssertionError("hash id " + code);
    }

    static boolean verdict(byte[] key, byte[] signature, byte[] context, HashId hashId, byte[] message) {
        try {
            return new VerifyingKey(key).verify(signature, message, context, hashId);
        } catch (FalconException exception) {
            return false;
        }
    }

    @Test
    void formalVectors() throws IOException {
        for (int logn : new int[] {9, 10}) {
            List<String> lines = Files.readAllLines(VectorsTest.VECTORS.resolve("formal/logn" + logn + ".txt"));
            int accepted = 0;
            for (String line : lines) {
                String[] f = line.split(" ");
                assertEquals(10, f.length, line);
                boolean result = verdict(field(f[6]), field(f[7]), field(f[8]), hashId(f[5]), field(f[9]));
                assertEquals(f[1].equals("accept"), result, "logn " + logn + " " + f[0]);
                if (result) accepted++;
            }
            assertTrue(accepted > 0 && accepted < lines.size());
        }
    }
}
