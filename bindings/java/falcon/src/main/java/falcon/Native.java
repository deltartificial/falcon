package falcon;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;

/** The JNI shim over the C ABI. Every method returns a status of the C ABI. */
final class Native {
    static final int DECODED_SIGNING_KEY_SIZE = 122880;
    static final int DECODED_VERIFYING_KEY_SIZE = 4096;
    static final int KEYGEN_SCRATCH_SIZE = 49152;
    private static final int STORAGE_ALIGNMENT = 8;
    static final int STORAGE_SIZE_MAX = Integer.MAX_VALUE - STORAGE_ALIGNMENT;

    static {
        load();
    }

    private Native() {}

    static native int keygen(int logn, byte[] seed, byte[] signingKey, byte[] verifyingKey, ByteBuffer scratch);

    static native int signingKeyDecode(ByteBuffer storage, byte[] encoded);

    static native int signingKeyClear(ByteBuffer storage);

    static native int signingKeyToVerifyingKey(ByteBuffer storage, byte[] verifyingKey);

    static native int sign(
            ByteBuffer storage, byte[] randomness, byte[] context, int hashId, byte[] message, byte[] signature);

    static native int verifyingKeyDecode(ByteBuffer storage, byte[] encoded);

    static native int verifyDecoded(ByteBuffer storage, byte[] signature, byte[] context, int hashId, byte[] message);

    static native int batchItemSize();

    static native int batchTable(ByteBuffer[] keys, ByteBuffer data, int[] layout, int[] hashIds, ByteBuffer table);

    static native int verifyBatchTable(ByteBuffer table, int count, byte[] results, int workers);

    /** Direct memory of at least {@code size} bytes, aligned for the C ABI's storage. */
    static ByteBuffer storage(int size) {
        return ByteBuffer.allocateDirect(size + STORAGE_ALIGNMENT).alignedSlice(STORAGE_ALIGNMENT);
    }

    static void check(int status) {
        if (status != Status.OK.code()) {
            throw new FalconException(status);
        }
    }

    /**
     * Loads, in order: the file named by the {@code falcon.library} system property, the library
     * bundled in the jar for this platform, or {@code falcon_jni} from {@code java.library.path}.
     */
    private static void load() {
        String path = System.getProperty("falcon.library");
        if (path != null) {
            System.load(path);
            return;
        }
        String name = System.mapLibraryName("falcon_jni");
        String resource = "/falcon/native/" + platform() + "/" + name;
        try (InputStream input = Native.class.getResourceAsStream(resource)) {
            if (input == null) {
                System.loadLibrary("falcon_jni");
                return;
            }
            Path directory = Files.createTempDirectory("falcon-jni");
            Path file = directory.resolve(name);
            Files.copy(input, file, StandardCopyOption.REPLACE_EXISTING);
            file.toFile().deleteOnExit();
            directory.toFile().deleteOnExit();
            System.load(file.toString());
        } catch (IOException exception) {
            throw new UnsatisfiedLinkError("cannot extract " + resource + ": " + exception);
        }
    }

    /** {@code <os>-<arch>}, as the build names the bundled library's directory. */
    static String platform() {
        String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch").toLowerCase(Locale.ROOT);
        String system = os.startsWith("mac") ? "macos" : os.startsWith("windows") ? "windows" : "linux";
        String machine = arch.equals("amd64") || arch.equals("x86_64") ? "x86_64" : arch;
        return system + "-" + (machine.equals("arm64") ? "aarch64" : machine);
    }
}
