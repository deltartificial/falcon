using System.Security.Cryptography;

namespace Falcon;

/// <summary>
/// A decoded signing key (120 KiB of native memory). Signing is thread-safe, one signature at a time per
/// key. <see cref="Dispose"/> wipes it.
/// </summary>
public sealed unsafe class SigningKey : IDisposable
{
    /// <summary>Length of a key generation seed.</summary>
    public const int SeedSize = 32;

    /// <summary>Length of the randomness of one signature.</summary>
    public const int RandomnessSize = 40;

    /// <summary>Length of the longest context.</summary>
    public const int ContextSizeMax = 255;

    /// <summary>Length of an external μ.</summary>
    public const int ExternalMuSize = 64;

    private readonly byte[] encoded;
    private readonly Storage decoded;
    private readonly Lock gate = new();

    /// <summary>Checks and decodes an encoded signing key.</summary>
    /// <exception cref="FalconException">The key fails its checks or is of no supported length.</exception>
    public SigningKey(ReadOnlySpan<byte> encoded)
    {
        Degree = DegreeExtensions.Of(encoded.Length, DegreeExtensions.SigningKeySize)
            ?? throw new FalconException(Status.InvalidSigningKey);
        this.encoded = encoded.ToArray();
        decoded = new Storage(Native.DecodedSigningKeySize, secret: true);
        fixed (byte* key = this.encoded)
        {
            var status = Native.falcon_signing_key_decode(decoded.Pointer, decoded.Size, key, (nuint)this.encoded.Length);
            if (status != 0)
            {
                Dispose();
                Native.Check(status);
            }
        }
    }

    /// <summary>Wipes the encoded key of a key collected without <see cref="Dispose"/>; its storage wipes itself.</summary>
    ~SigningKey() => CryptographicOperations.ZeroMemory(encoded);

    /// <summary>The degree of the key.</summary>
    public Degree Degree { get; }

    /// <summary>A key pair from a 32-byte seed, which must come from a cryptographic random source.</summary>
    public static (SigningKey SigningKey, VerifyingKey VerifyingKey) Generate(Degree degree, ReadOnlySpan<byte> seed)
    {
        var (signingKey, verifyingKey) = GenerateEncoded(degree, seed);
        try
        {
            return (new SigningKey(signingKey), new VerifyingKey(verifyingKey));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signingKey);
        }
    }

    /// <summary>
    /// The encoded keys of <see cref="Generate(Degree, ReadOnlySpan{byte})"/>, not decoded. The caller wipes the
    /// signing key (<see cref="CryptographicOperations.ZeroMemory"/>) when done with it.
    /// </summary>
    public static (byte[] SigningKey, byte[] VerifyingKey) GenerateEncoded(Degree degree, ReadOnlySpan<byte> seed)
    {
        if (seed.Length != SeedSize)
        {
            throw new ArgumentException($"seed must be {SeedSize} bytes", nameof(seed));
        }
        var signingKey = new byte[degree.SigningKeySize()];
        var verifyingKey = new byte[degree.VerifyingKeySize()];
        using var scratch = new Storage(Native.KeygenScratchSize, secret: false);
        int status;
        fixed (byte* seedPointer = seed)
        fixed (byte* signingPointer = signingKey)
        fixed (byte* verifyingPointer = verifyingKey)
        {
            status = Native.falcon_keygen(degree.Logn(), seedPointer, signingPointer, (nuint)signingKey.Length,
                verifyingPointer, (nuint)verifyingKey.Length, scratch.Pointer, scratch.Size);
        }
        if (status != 0)
        {
            CryptographicOperations.ZeroMemory(signingKey);
            Native.Check(status);
        }
        return (signingKey, verifyingKey);
    }

    /// <summary>A key pair from a seed of <see cref="RandomNumberGenerator"/>.</summary>
    public static (SigningKey SigningKey, VerifyingKey VerifyingKey) Generate(Degree degree = Degree.Falcon512)
    {
        Span<byte> seed = stackalloc byte[SeedSize];
        RandomNumberGenerator.Fill(seed);
        try
        {
            return Generate(degree, seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>A copy of the encoded key.</summary>
    public byte[] ToArray()
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(decoded.IsClosed, this);
            return (byte[])encoded.Clone();
        }
    }

    /// <summary>The public half of the key.</summary>
    public VerifyingKey GetVerifyingKey()
    {
        var verifyingKey = new byte[Degree.VerifyingKeySize()];
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(decoded.IsClosed, this);
            fixed (byte* pointer = verifyingKey)
            {
                Native.Check(Native.falcon_signing_key_to_verifying_key(decoded.Pointer, pointer, (nuint)verifyingKey.Length));
            }
            GC.KeepAlive(this);
        }
        return new VerifyingKey(verifyingKey);
    }

    /// <summary>Signs the message, given as <paramref name="hashId"/> says, with randomness of <see cref="RandomNumberGenerator"/>.</summary>
    public Signature Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default, HashId hashId = HashId.Raw)
    {
        Span<byte> randomness = stackalloc byte[RandomnessSize];
        RandomNumberGenerator.Fill(randomness);
        try
        {
            return Sign(message, context, hashId, randomness);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(randomness);
        }
    }

    /// <summary>Signs with 40 bytes of randomness, fresh for each signature.</summary>
    public Signature Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, HashId hashId, ReadOnlySpan<byte> randomness)
    {
        var signature = new byte[Degree.SignatureSize()];
        Sign(signature, message, context, hashId, randomness);
        return new Signature(signature, true);
    }

    /// <summary>Signs into <paramref name="destination"/>, exactly <see cref="DegreeExtensions.SignatureSize"/> bytes.</summary>
    /// <exception cref="FalconException">A bad argument (status), zeroing the destination.</exception>
    public void Sign(Span<byte> destination, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, HashId hashId,
        ReadOnlySpan<byte> randomness)
    {
        if (randomness.Length != RandomnessSize)
        {
            throw new ArgumentException($"randomness must be {RandomnessSize} bytes", nameof(randomness));
        }
        int status;
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(decoded.IsClosed, this);
            fixed (byte* randomnessPointer = randomness)
            fixed (byte* contextPointer = context)
            fixed (byte* messagePointer = message)
            fixed (byte* signaturePointer = destination)
            {
                status = Native.falcon_sign(decoded.Pointer, randomnessPointer, contextPointer, (nuint)context.Length,
                    (uint)hashId, messagePointer, (nuint)message.Length, signaturePointer, (nuint)destination.Length);
            }
            GC.KeepAlive(this);
        }
        Native.Check(status);
    }

    /// <summary>Wipes the key; signing afterwards throws <see cref="ObjectDisposedException"/>.</summary>
    public void Dispose()
    {
        lock (gate)
        {
            CryptographicOperations.ZeroMemory(encoded);
            decoded.Dispose();
        }
        GC.SuppressFinalize(this);
    }
}
