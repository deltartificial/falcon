namespace Falcon;

/// <summary>FN-DSA-512 or FN-DSA-1024.</summary>
public enum Degree
{
    Falcon512 = 512,
    Falcon1024 = 1024,
}

/// <summary>How the message is given: raw, pre-hashed with the hash named, or a 64-byte external μ.</summary>
public enum HashId : uint
{
    Raw = 0x00,
    Sha256 = 0x01,
    Sha384 = 0x02,
    Sha512 = 0x03,
    Sha512_256 = 0x06,
    Sha3_256 = 0x08,
    Sha3_384 = 0x09,
    Sha3_512 = 0x0A,
    Shake128 = 0x0B,
    Shake256 = 0x0C,
    ExternalMu = 0xFE,
}

/// <summary>A status code of the C ABI.</summary>
public enum Status
{
    Ok = 0,
    InvalidArgument = -1,
    BufferLength = -2,
    Alignment = -3,
    NotDecoded = -4,
    InvalidSigningKey = -5,
    InvalidVerifyingKey = -6,
    InvalidSignature = -7,
    ContextTooLong = -8,
    InvalidMessage = -9,
    SigningFailed = -10,
    FaultDetected = -11,
}

/// <summary>A status of the C ABI other than <see cref="Status.Ok"/>.</summary>
public sealed class FalconException(Status status) : Exception($"falcon: {status}")
{
    /// <summary>The status returned by the library.</summary>
    public Status Status { get; } = status;
}

/// <summary>Sizes of a degree.</summary>
public static class DegreeExtensions
{
    /// <summary>log2 of the degree, as the C ABI takes it.</summary>
    public static uint Logn(this Degree degree) => degree switch
    {
        Degree.Falcon512 => 9,
        Degree.Falcon1024 => 10,
        _ => throw new ArgumentOutOfRangeException(nameof(degree), degree, "not 512 or 1024"),
    };

    /// <summary>Length of an encoded signing key.</summary>
    public static int SigningKeySize(this Degree degree) => (int)Native.falcon_signing_key_size(degree.Logn());

    /// <summary>Length of an encoded verifying key.</summary>
    public static int VerifyingKeySize(this Degree degree) => (int)Native.falcon_verifying_key_size(degree.Logn());

    /// <summary>Length of a signature.</summary>
    public static int SignatureSize(this Degree degree) => (int)Native.falcon_signature_size(degree.Logn());

    internal static Degree? Of(int length, Func<Degree, int> size) =>
        size(Degree.Falcon512) == length ? Degree.Falcon512
        : size(Degree.Falcon1024) == length ? Degree.Falcon1024
        : null;
}

/// <summary>An encoded signature.</summary>
public sealed class Signature
{
    private readonly byte[] bytes;

    /// <summary>A copy of an encoded signature.</summary>
    public Signature(ReadOnlySpan<byte> encoded) => bytes = encoded.ToArray();

    internal Signature(byte[] owned, bool _) => bytes = owned;

    /// <summary>The encoded signature.</summary>
    public ReadOnlySpan<byte> Span => bytes;

    /// <summary>Its length in bytes.</summary>
    public int Length => bytes.Length;

    /// <summary>A copy of the encoded signature.</summary>
    public byte[] ToArray() => (byte[])bytes.Clone();

    /// <summary>The encoded signature.</summary>
    public static implicit operator ReadOnlySpan<byte>(Signature signature) => signature.bytes;

    /// <summary>The encoded signature.</summary>
    public static implicit operator ReadOnlyMemory<byte>(Signature signature) => signature.bytes;
}
