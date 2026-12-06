using System.Diagnostics;

namespace Falcon;

/// <summary>
/// Items prepared once for batch verification: their signatures, messages and contexts copied into native
/// memory and the C array of items built, so that each <see cref="Verify"/> is one native call with no copy or
/// pin. The batch holds its keys; later changes to the items do not affect it. <see cref="Verify"/> is
/// thread-safe; <see cref="Dispose"/> frees the native memory.
/// </summary>
public sealed unsafe class Batch : IDisposable
{
    private readonly VerifyingKey[] keys;
    private readonly Storage data;
    private readonly Storage table;

    /// <summary>Copies the items into native memory.</summary>
    public Batch(IReadOnlyList<BatchItem> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        // One read of the items: a list changed between the sizing and the copying would overflow data.
        var snapshot = items.ToArray();
        Count = snapshot.Length;
        keys = new VerifyingKey[Count];
        nuint total = 0;
        for (var index = 0; index < Count; index += 1)
        {
            var item = snapshot[index];
            keys[index] = item.Key ?? throw new ArgumentException("item without a key", nameof(items));
            total = checked(total + (nuint)item.Signature.Length + (nuint)item.Message.Length + (nuint)item.Context.Length);
        }
        data = new Storage(Math.Max(total, 1), secret: false);
        table = new Storage(checked((nuint)Math.Max(Count, 1) * (nuint)sizeof(Native.BatchItem)), secret: false);
        var bytes = (byte*)data.Pointer;
        var native = (Native.BatchItem*)table.Pointer;
        for (var index = 0; index < Count; index += 1)
        {
            var item = snapshot[index];
            native[index] = new Native.BatchItem
            {
                DecodedVerifyingKey = keys[index].Decoded.Pointer,
                Signature = Place(item.Signature.Span, ref bytes),
                SignatureLength = (nuint)item.Signature.Length,
                Message = Place(item.Message.Span, ref bytes),
                MessageLength = (nuint)item.Message.Length,
                Context = Place(item.Context.Span, ref bytes),
                ContextLength = (nuint)item.Context.Length,
                HashId = (uint)item.HashId,
            };
        }
        Debug.Assert(bytes == (byte*)data.Pointer + total);
    }

    /// <summary>The number of items.</summary>
    public int Count { get; }

    private static byte* Place(ReadOnlySpan<byte> source, ref byte* destination)
    {
        var start = destination;
        source.CopyTo(new Span<byte>(start, source.Length));
        destination += source.Length;
        return start;
    }

    /// <summary>
    /// For each item, whether <c>item.Key.Verify(...)</c> would return true (false for any error), verified
    /// on up to <paramref name="workers"/> threads (0: one per CPU, capped at 64).
    /// </summary>
    public bool[] Verify(int workers = 0)
    {
        ObjectDisposedException.ThrowIf(table.IsClosed, this);
        var results = new byte[Count];
        if (Count == 0)
        {
            return [];
        }
        bool tableHeld = false, dataHeld = false;
        try
        {
            table.DangerousAddRef(ref tableHeld);
            data.DangerousAddRef(ref dataHeld);
            fixed (byte* resultsPointer = results)
            {
                Native.Check(Native.falcon_verify_batch((Native.BatchItem*)table.Pointer, (nuint)Count, resultsPointer,
                    (uint)Math.Max(workers, 0)));
            }
        }
        finally
        {
            if (dataHeld)
            {
                data.DangerousRelease();
            }
            if (tableHeld)
            {
                table.DangerousRelease();
            }
            GC.KeepAlive(keys);
        }
        return Array.ConvertAll(results, result => result == 1);
    }

    /// <summary>Frees the native memory; verifying afterwards throws <see cref="ObjectDisposedException"/>.</summary>
    public void Dispose()
    {
        table.Dispose();
        data.Dispose();
    }
}
