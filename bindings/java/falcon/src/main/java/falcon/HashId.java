package falcon;

/** How the message is given: raw, pre-hashed with the hash named, or a 64-byte external mu. */
public enum HashId {
    RAW(0x00),
    SHA256(0x01),
    SHA384(0x02),
    SHA512(0x03),
    SHA512_256(0x06),
    SHA3_256(0x08),
    SHA3_384(0x09),
    SHA3_512(0x0A),
    SHAKE128(0x0B),
    SHAKE256(0x0C),
    EXTERNAL_MU(0xFE);

    private final int code;

    HashId(int code) {
        this.code = code;
    }

    /** The value of the C ABI, the last byte of the hash's NIST OID. */
    public int code() {
        return code;
    }
}
