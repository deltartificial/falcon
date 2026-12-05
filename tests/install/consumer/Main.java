import falcon.Degree;
import falcon.HashId;
import falcon.KeyPair;
import falcon.Signature;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class Main {
    public static void main(String[] arguments) {
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) 42);
        byte[] message = "message".getBytes(StandardCharsets.UTF_8);
        byte[] context = "context".getBytes(StandardCharsets.UTF_8);
        KeyPair pair = KeyPair.generate(Degree.FALCON_512, seed);
        Signature signature = pair.signingKey().sign(message, context, HashId.RAW);
        if (!pair.verifyingKey().verify(signature, message, context, HashId.RAW)) {
            throw new AssertionError("signature rejected");
        }
        if (pair.verifyingKey().verify(signature, "other".getBytes(StandardCharsets.UTF_8), context, HashId.RAW)) {
            throw new AssertionError("a signature of another message verified");
        }
        System.out.println("java: keygen, sign and verify ok");
    }
}
