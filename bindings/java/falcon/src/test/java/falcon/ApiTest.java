package falcon;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class ApiTest {
    static final byte[] MESSAGE = "message".getBytes(StandardCharsets.US_ASCII);
    static final byte[] CONTEXT = "context".getBytes(StandardCharsets.US_ASCII);
    static final byte[] EMPTY = new byte[0];

    static void assertStatus(Status status, Executable executable) {
        assertEquals(status, assertThrows(FalconException.class, executable).status());
    }

    static byte[] altered(byte[] signature) {
        byte[] copy = signature.clone();
        copy[copy.length / 2] ^= 0x10;
        return copy;
    }

    @Test
    void roundTrip() throws Exception {
        for (Degree degree : Degree.values()) {
            KeyPair pair = KeyPair.generate(degree);
            SigningKey sk = pair.signingKey();
            VerifyingKey vk = pair.verifyingKey();
            assertEquals(degree, sk.degree());
            assertEquals(degree, vk.degree());
            assertEquals(degree.verifyingKeySize(), vk.toBytes().length);
            assertEquals(vk, sk.verifyingKey());
            Signature signature = new SigningKey(sk.toBytes()).sign(MESSAGE, CONTEXT, HashId.RAW);
            assertEquals(degree.signatureSize(), signature.length());
            assertTrue(vk.verify(signature, MESSAGE, CONTEXT, HashId.RAW));
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(MESSAGE);
            assertTrue(vk.verify(sk.sign(digest, EMPTY, HashId.SHA256), digest, EMPTY, HashId.SHA256));
            byte[] mu = new byte[64];
            assertTrue(vk.verify(sk.sign(mu, EMPTY, HashId.EXTERNAL_MU), mu, EMPTY, HashId.EXTERNAL_MU));
        }
    }

    @Test
    void deterministic() {
        byte[] seed = new byte[32];
        byte[] randomness = new byte[40];
        for (int i = 0; i < randomness.length; i++) {
            randomness[i] = (byte) i;
            if (i < seed.length) seed[i] = (byte) i;
        }
        SigningKey first = KeyPair.generate(Degree.FALCON_512, seed).signingKey();
        SigningKey second = KeyPair.generate(Degree.FALCON_512, seed).signingKey();
        assertArrayEquals(first.toBytes(), second.toBytes());
        assertEquals(first.sign(MESSAGE, EMPTY, HashId.RAW, randomness), second.sign(MESSAGE, EMPTY, HashId.RAW, randomness));
    }

    @Test
    void rejectedSignatures() {
        KeyPair pair = KeyPair.generate(Degree.FALCON_512);
        VerifyingKey vk = pair.verifyingKey();
        byte[] signature = pair.signingKey().sign(MESSAGE).toBytes();
        VerifyingKey other = KeyPair.generate(Degree.FALCON_512).verifyingKey();
        assertTrue(vk.verify(signature, MESSAGE, EMPTY, HashId.RAW));
        assertFalse(vk.verify(signature, "other".getBytes(StandardCharsets.US_ASCII), EMPTY, HashId.RAW));
        assertFalse(vk.verify(signature, MESSAGE, new byte[] {'x'}, HashId.RAW));
        assertFalse(other.verify(signature, MESSAGE, EMPTY, HashId.RAW));
        assertFalse(vk.verify(altered(signature), MESSAGE, EMPTY, HashId.RAW));
        assertFalse(vk.verify(Arrays.copyOfRange(signature, 1, signature.length), MESSAGE, EMPTY, HashId.RAW));
        assertFalse(vk.verify(EMPTY, MESSAGE, EMPTY, HashId.RAW));
    }

    @Test
    void badArguments() {
        KeyPair pair = KeyPair.generate(Degree.FALCON_512);
        SigningKey sk = pair.signingKey();
        VerifyingKey vk = pair.verifyingKey();
        Signature signature = sk.sign(MESSAGE);
        byte[] longContext = new byte[256];
        assertStatus(Status.CONTEXT_TOO_LONG, () -> vk.verify(signature, MESSAGE, longContext, HashId.RAW));
        assertStatus(Status.INVALID_MESSAGE, () -> vk.verify(signature, MESSAGE, EMPTY, HashId.EXTERNAL_MU));
        assertStatus(Status.CONTEXT_TOO_LONG, () -> sk.sign(MESSAGE, longContext, HashId.RAW));
        assertStatus(Status.INVALID_MESSAGE, () -> sk.sign(MESSAGE, EMPTY, HashId.EXTERNAL_MU));
        byte[] encoded = vk.toBytes();
        assertStatus(Status.INVALID_VERIFYING_KEY, () -> new VerifyingKey(Arrays.copyOf(encoded, encoded.length - 1)));
        assertStatus(Status.INVALID_VERIFYING_KEY, () -> new VerifyingKey(new byte[encoded.length]));
        byte[] signingKey = sk.toBytes();
        assertStatus(Status.INVALID_SIGNING_KEY, () -> new SigningKey(Arrays.copyOf(signingKey, signingKey.length - 1)));
        signingKey[0] ^= (byte) 0xFF;
        assertStatus(Status.INVALID_SIGNING_KEY, () -> new SigningKey(signingKey));
        assertThrows(IllegalArgumentException.class, () -> sk.sign(MESSAGE, EMPTY, HashId.RAW, new byte[39]));
        assertThrows(IllegalArgumentException.class, () -> KeyPair.generate(Degree.FALCON_512, new byte[31]));
        assertThrows(IllegalArgumentException.class, () -> KeyPair.generateEncoded(Degree.FALCON_512, new byte[31]));
        assertThrows(NullPointerException.class, () -> vk.verify(signature, null));
    }

    @Test
    void closed() {
        KeyPair pair = KeyPair.generate(Degree.FALCON_512);
        SigningKey key;
        try (SigningKey copy = new SigningKey(pair.signingKey().toBytes())) {
            key = copy;
            key.sign(MESSAGE);
        }
        assertStatus(Status.NOT_DECODED, () -> key.sign(MESSAGE));
        assertArrayEquals(new byte[Degree.FALCON_512.signingKeySize()], key.toBytes());
    }

    @Test
    void batchEqualsOneByOne() {
        SecureRandom random = new SecureRandom();
        List<BatchItem> items = new ArrayList<>();
        for (Degree degree : Degree.values()) {
            KeyPair pair = KeyPair.generate(degree);
            VerifyingKey vk = pair.verifyingKey();
            VerifyingKey other = KeyPair.generate(degree).verifyingKey();
            for (int index = 0; index < 4; index++) {
                byte[] context = new byte[index];
                byte[] message = new byte[10 + index];
                random.nextBytes(message);
                byte[] signature = pair.signingKey().sign(message, context, HashId.RAW).toBytes();
                items.add(new BatchItem(vk, signature, message, context, HashId.RAW));
                items.add(new BatchItem(vk, altered(signature), message, context, HashId.RAW));
                items.add(new BatchItem(other, signature, message, context, HashId.RAW));
                items.add(new BatchItem(vk, signature, message, "wrong".getBytes(StandardCharsets.US_ASCII), HashId.RAW));
                items.add(new BatchItem(vk, Arrays.copyOfRange(signature, 1, signature.length), message, context, HashId.RAW));
                items.add(new BatchItem(vk, signature, message, context, HashId.EXTERNAL_MU));
                items.add(new BatchItem(vk, signature, message, new byte[256], HashId.RAW));
            }
        }
        List<BatchItem> all = new ArrayList<>();
        while (all.size() < 300) all.addAll(items);
        all = all.subList(0, 300);
        boolean[] expected = new boolean[all.size()];
        for (int i = 0; i < expected.length; i++) expected[i] = oneByOne(all.get(i));
        int valid = 0;
        for (boolean result : expected) valid += result ? 1 : 0;
        assertTrue(valid > 0 && valid < expected.length);
        for (int workers : new int[] {0, 1, 2, 7, 64}) {
            for (int count : new int[] {0, 1, 9, 100, all.size()}) {
                assertArrayEquals(Arrays.copyOf(expected, count), Falcon.verifyBatch(all.subList(0, count), workers),
                        "workers " + workers + ", count " + count);
            }
        }
        Batch batch = new Batch(all);
        assertEquals(all.size(), batch.size());
        for (int workers : new int[] {0, 1, 3}) {
            assertArrayEquals(expected, batch.verify(workers), "prepared, workers " + workers);
        }
        assertArrayEquals(new boolean[0], new Batch(List.of()).verify());
    }

    static boolean oneByOne(BatchItem item) {
        try {
            return item.key.verify(item.signature, item.message, item.context, item.hashId);
        } catch (FalconException exception) {
            return false;
        }
    }
}
