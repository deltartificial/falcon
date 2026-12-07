namespace Falcon;

/// <summary>A decoded verifying key. Verification is thread-safe.</summary>
public sealed unsafe class VerifyingKey : IEquatable<VerifyingKey>
{
    private readonly byte[] encoded;
    private readonly Storage decoded;

    /// <summary>Decodes an encoded verifying key.</summary>
    /// <exception cref="FalconException">The key is badly encoded or of no supported length.</exception>
    public VerifyingKey(ReadOnlySpan<byte> encoded)
    {
        Degree = DegreeExtensions.Of(encoded.Length, DegreeExtensions.VerifyingKeySize)
            ?? throw new FalconException(Status.InvalidVerifyingKey);
        this.encoded = encoded.ToArray();
        decoded = new Storage(Native.DecodedVerifyingKeySize, secret: false);
        int status;
        fixed (byte* key = this.encoded)
        {
            status = Native.falcon_verifying_key_decode(decoded.Pointer, decoded.Size, key, (nuint)this.encoded.Length);
        }
        if (status != 0)
        {
            decoded.Dispose();
            Native.Check(status);
        }
    }

    /// <summary>The degree of the key.</summary>
    public Degree Degree { get; }

    internal Storage Decoded => decoded;

    /// <summary>A copy of the encoded key.</summary>
    public byte[] ToArray() => (byte[])encoded.Clone();

    /// <summary>True when the signature is valid, false when it does not verify.</summary>
    /// <exception cref="FalconException">A bad argument: context over 255 bytes, unknown hash id, external μ not 64 bytes.</exception>
    public bool Verify(ReadOnlySpan<byte> signature, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default,
        HashId hashId = HashId.Raw)
    {
        int status;
        fixed (byte* signaturePointer = signature)
        fixed (byte* messagePointer = message)
        fixed (byte* contextPointer = context)
        {
            status = Native.falcon_verify_decoded(decoded.Pointer, signaturePointer, (nuint)signature.Length,
                contextPointer, (nuint)context.Length, (uint)hashId, messagePointer, (nuint)message.Length);
        }
        GC.KeepAlive(this);
        if (status == (int)Status.InvalidSignature)
        {
            return false;
        }
        Native.Check(status);
        return true;
    }

    /// <summary>
    /// For each item, whether <c>item.Key.Verify(...)</c> would return true (false for any error), verified
    /// on up to <paramref name="workers"/> threads (0: one per CPU, capped at 64). The same as
    /// <c>new Batch(items).Verify(workers)</c>; keep the <see cref="Batch"/> to verify the items again.
    /// </summary>
    public static bool[] VerifyBatch(IReadOnlyList<BatchItem> items, int workers = 0)
    {
        using var batch = new Batch(items);
        return batch.Verify(workers);
    }

    /// <inheritdoc/>
    public bool Equals(VerifyingKey? other) => other is not null && encoded.AsSpan().SequenceEqual(other.encoded);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as VerifyingKey);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(encoded);
        return hash.ToHashCode();
    }
}

/// <summary>One signature of a batch.</summary>
public readonly record struct BatchItem(
    VerifyingKey Key,
    ReadOnlyMemory<byte> Signature,
    ReadOnlyMemory<byte> Message,
    ReadOnlyMemory<byte> Context = default,
    HashId HashId = HashId.Raw);
