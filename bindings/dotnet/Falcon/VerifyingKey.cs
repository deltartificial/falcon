using System.Buffers;

namespace Falcon;

/// <summary>A decoded verifying key. Verification is thread-safe.</summary>
public sealed unsafe class VerifyingKey : IEquatable<VerifyingKey>
{
    private readonly byte[] encoded;
    private readonly Storage decoded = new(Native.DecodedVerifyingKeySize, secret: false);

    /// <summary>Decodes an encoded verifying key.</summary>
    /// <exception cref="FalconException">The key is badly encoded or of no supported length.</exception>
    public VerifyingKey(ReadOnlySpan<byte> encoded)
    {
        Degree = DegreeExtensions.Of(encoded.Length, DegreeExtensions.VerifyingKeySize)
            ?? throw new FalconException(Status.InvalidVerifyingKey);
        this.encoded = encoded.ToArray();
        fixed (byte* key = this.encoded)
        {
            Native.Check(Native.falcon_verifying_key_decode(decoded.Pointer, decoded.Size, key, (nuint)this.encoded.Length));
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
    /// on up to <paramref name="workers"/> threads (0: one per CPU, capped at 64).
    /// </summary>
    public static bool[] VerifyBatch(IReadOnlyList<BatchItem> items, int workers = 0)
    {
        ArgumentNullException.ThrowIfNull(items);
        var native = new Native.BatchItem[items.Count];
        var results = new byte[items.Count];
        var pins = new List<MemoryHandle>(items.Count * 3);
        try
        {
            for (var index = 0; index < items.Count; index += 1)
            {
                var item = items[index];
                var signature = item.Signature.Pin();
                pins.Add(signature);
                var message = item.Message.Pin();
                pins.Add(message);
                var context = item.Context.Pin();
                pins.Add(context);
                native[index] = new Native.BatchItem
                {
                    DecodedVerifyingKey = item.Key.Decoded.Pointer,
                    Signature = (byte*)signature.Pointer,
                    SignatureLength = (nuint)item.Signature.Length,
                    Message = (byte*)message.Pointer,
                    MessageLength = (nuint)item.Message.Length,
                    Context = (byte*)context.Pointer,
                    ContextLength = (nuint)item.Context.Length,
                    HashId = (uint)item.HashId,
                };
            }
            fixed (Native.BatchItem* nativePointer = native)
            fixed (byte* resultsPointer = results)
            {
                Native.Check(Native.falcon_verify_batch(nativePointer, (nuint)native.Length, resultsPointer,
                    (uint)Math.Max(workers, 0)));
            }
        }
        finally
        {
            foreach (var pin in pins)
            {
                pin.Dispose();
            }
            GC.KeepAlive(items);
        }
        return Array.ConvertAll(results, result => result == 1);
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
