package falcon;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.function.ToIntFunction;
import org.junit.jupiter.api.Test;

class VectorsTest {
    static final Path VECTORS = Path.of(System.getProperty("falcon.vectors", "../../../vectors"));
    static final int VECTORS_PER_DEGREE = 10;
    static final int BULK_SIGNATURES = 64;
    static final byte[] DOMAIN = ascii("domain");
    static final HexFormat HEX = HexFormat.of();

    static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    static List<String[]> rows(String name, Degree degree) throws IOException {
        List<String[]> rows = new ArrayList<>();
        for (String line : Files.readAllLines(VECTORS.resolve(name))) {
            String[] fields = line.split(" ");
            if (fields[0].equals(Integer.toString(degree.logn()))) rows.add(fields);
        }
        return rows;
    }

    static byte[] sha3(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA3-256").digest(data);
        } catch (NoSuchAlgorithmException exception) {
            throw new AssertionError(exception);
        }
    }

    static byte[] littleEndian(int value) {
        return new byte[] {(byte) value, (byte) (value >>> 8), (byte) (value >>> 16), (byte) (value >>> 24)};
    }

    static byte[] knownAnswerStream(Degree degree, int index) {
        return Shake256.digest(KeyPair.SEED_SIZE + SigningKey.RANDOMNESS_SIZE, new byte[] {(byte) degree.logn()},
                littleEndian(index));
    }

    static HashId knownAnswerHash(int index) {
        return index % 2 == 0 ? HashId.RAW : HashId.SHA3_256;
    }

    static byte[] knownAnswerMessage(int index) {
        return index % 2 == 0 ? ascii("message") : sha3(ascii("message"));
    }

    /** Item of a file of known answers for logn 2 to 10, where the two supported degrees come last. */
    static byte[] tail(byte[] data, Degree degree, int index, ToIntFunction<Degree> size) {
        int end = data.length;
        if (degree == Degree.FALCON_512) end -= VECTORS_PER_DEGREE * size.applyAsInt(Degree.FALCON_1024);
        int start = end - (VECTORS_PER_DEGREE - index) * size.applyAsInt(degree);
        return Arrays.copyOfRange(data, start, start + size.applyAsInt(degree));
    }

    static KeyPair generate(Degree degree, int index) {
        return KeyPair.generate(degree, Arrays.copyOf(knownAnswerStream(degree, index), KeyPair.SEED_SIZE));
    }

    @Test
    void keygen() throws IOException {
        for (Degree degree : Degree.values()) {
            for (String[] row : rows("keygen.txt", degree)) {
                KeyPair pair = generate(degree, Integer.parseInt(row[1]));
                assertEquals(row[2], HEX.formatHex(pair.signingKey().toBytes()));
                assertEquals(row[3], HEX.formatHex(pair.verifyingKey().toBytes()));
                KeyPair.Encoded encoded = KeyPair.generateEncoded(degree,
                        Arrays.copyOf(knownAnswerStream(degree, Integer.parseInt(row[1])), KeyPair.SEED_SIZE));
                assertEquals(row[2], HEX.formatHex(encoded.signingKey()));
                assertEquals(row[3], HEX.formatHex(encoded.verifyingKey()));
            }
        }
    }

    @Test
    void verify() throws IOException {
        for (Degree degree : Degree.values()) {
            for (String[] row : rows("verify.txt", degree)) {
                int index = Integer.parseInt(row[1]);
                VerifyingKey key = new VerifyingKey(HEX.parseHex(row[2]));
                byte[] signature = HEX.parseHex(row[3]);
                HashId hashId = knownAnswerHash(index);
                assertTrue(key.verify(signature, knownAnswerMessage(index), DOMAIN, hashId));
                assertFalse(key.verify(signature, ascii("other"), DOMAIN, hashId));
            }
        }
    }

    @Test
    void knownAnswers() throws IOException {
        byte[] signingKeys = Files.readAllBytes(VECTORS.resolve("signing_keys.bin"));
        byte[] signatures = Files.readAllBytes(VECTORS.resolve("kat_signatures.bin"));
        byte[] extras = Files.readAllBytes(VECTORS.resolve("extra_signatures.bin"));
        for (Degree degree : Degree.values()) {
            for (String[] row : rows("kat.txt", degree)) {
                int index = Integer.parseInt(row[1]);
                byte[] stream = knownAnswerStream(degree, index);
                KeyPair pair = generate(degree, index);
                byte[] signingKey = pair.signingKey().toBytes();
                assertArrayEquals(tail(signingKeys, degree, index, Degree::signingKeySize), signingKey);
                byte[] randomness = Arrays.copyOfRange(stream, KeyPair.SEED_SIZE, stream.length);
                byte[] signature = pair.signingKey()
                        .sign(knownAnswerMessage(index), DOMAIN, knownAnswerHash(index), randomness)
                        .toBytes();
                assertArrayEquals(tail(signatures, degree, index, Degree::signatureSize), signature);
                ByteArrayOutputStream all = new ByteArrayOutputStream();
                all.writeBytes(signingKey);
                all.writeBytes(pair.verifyingKey().toBytes());
                all.writeBytes(signature);
                assertEquals(row[2], HEX.formatHex(sha3(all.toByteArray())));
                assertArrayEquals(
                        tail(extras, degree, index, Degree::signatureSize), extraSignature(pair.signingKey(), index));
            }
        }
    }

    @Test
    void bulk() throws IOException {
        for (Degree degree : Degree.values()) {
            SigningKey key = generate(degree, 0).signingKey();
            ByteArrayOutputStream signatures = new ByteArrayOutputStream();
            for (int counter = 0; counter < BULK_SIGNATURES; counter++) {
                byte[] counterBytes = littleEndian(counter);
                byte[] randomness = Shake256.digest(
                        SigningKey.RANDOMNESS_SIZE, ascii("bulk"), new byte[] {(byte) degree.logn()}, counterBytes);
                ByteArrayOutputStream message = new ByteArrayOutputStream();
                message.writeBytes(ascii("bulk message "));
                message.writeBytes(counterBytes);
                signatures.writeBytes(
                        key.sign(message.toByteArray(), new byte[0], HashId.RAW, randomness).toBytes());
            }
            assertEquals(rows("bulk.txt", degree).get(0)[1], HEX.formatHex(sha3(signatures.toByteArray())));
        }
    }

    static byte[] extraSignature(SigningKey key, int index) {
        int logn = key.degree().logn();
        int contextLength = index * 28;
        int messageLength = 1 + index * 100 + logn;
        byte[] stream = Shake256.digest(SigningKey.RANDOMNESS_SIZE + contextLength + messageLength, ascii("extra"),
                new byte[] {(byte) logn, (byte) index});
        byte[] randomness = Arrays.copyOfRange(stream, 0, SigningKey.RANDOMNESS_SIZE);
        byte[] context = Arrays.copyOfRange(stream, SigningKey.RANDOMNESS_SIZE, SigningKey.RANDOMNESS_SIZE + contextLength);
        byte[] message = Arrays.copyOfRange(stream, SigningKey.RANDOMNESS_SIZE + contextLength, stream.length);
        if (index % 3 == 1) return key.sign(sha3(message), context, HashId.SHA3_256, randomness).toBytes();
        return key.sign(message, context, HashId.RAW, randomness).toBytes();
    }
}
