using System.Reflection;
using System.Runtime.InteropServices;

namespace Falcon;

/// <summary>The functions of include/fn_dsa.h.</summary>
internal static unsafe partial class Native
{
    public const string Library = "fn_dsa";
    public const nuint DecodedSigningKeySize = 122880;
    public const nuint DecodedVerifyingKeySize = 4096;
    public const nuint KeygenScratchSize = 49152;
    public const nuint StorageAlignment = 8;

    // FALCON_LIBRARY, when set, names the library; else the runtime probes the application
    // directory and runtimes/<rid>/native.
    static Native() => NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, Resolve);

    private static IntPtr Resolve(string name, Assembly assembly, DllImportSearchPath? searchPath)
    {
        var path = Environment.GetEnvironmentVariable("FALCON_LIBRARY");
        return name == Library && !string.IsNullOrEmpty(path) ? NativeLibrary.Load(path) : IntPtr.Zero;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct BatchItem
    {
        public byte* VerifyingKey;
        public nuint VerifyingKeyLength;
        public void* DecodedVerifyingKey;
        public byte* Signature;
        public nuint SignatureLength;
        public byte* Context;
        public nuint ContextLength;
        public byte* Message;
        public nuint MessageLength;
        public uint HashId;
    }

    [LibraryImport(Library)]
    public static partial nuint falcon_signing_key_size(uint logn);

    [LibraryImport(Library)]
    public static partial nuint falcon_verifying_key_size(uint logn);

    [LibraryImport(Library)]
    public static partial nuint falcon_signature_size(uint logn);

    [LibraryImport(Library)]
    public static partial int falcon_keygen(uint logn, byte* seed, byte* signingKey, nuint signingKeyLength,
        byte* verifyingKey, nuint verifyingKeyLength, void* scratch, nuint scratchLength);

    [LibraryImport(Library)]
    public static partial int falcon_signing_key_decode(void* storage, nuint storageLength, byte* signingKey,
        nuint signingKeyLength);

    [LibraryImport(Library)]
    public static partial int falcon_signing_key_clear(void* storage, nuint storageLength);

    [LibraryImport(Library)]
    public static partial int falcon_signing_key_to_verifying_key(void* storage, byte* verifyingKey,
        nuint verifyingKeyLength);

    [LibraryImport(Library)]
    public static partial int falcon_sign(void* storage, byte* randomness, byte* context, nuint contextLength,
        uint hashId, byte* message, nuint messageLength, byte* signature, nuint signatureLength);

    [LibraryImport(Library)]
    public static partial int falcon_verify(byte* verifyingKey, nuint verifyingKeyLength, byte* signature,
        nuint signatureLength, byte* context, nuint contextLength, uint hashId, byte* message, nuint messageLength);

    [LibraryImport(Library)]
    public static partial int falcon_verifying_key_decode(void* storage, nuint storageLength, byte* verifyingKey,
        nuint verifyingKeyLength);

    [LibraryImport(Library)]
    public static partial int falcon_verify_decoded(void* storage, byte* signature, nuint signatureLength,
        byte* context, nuint contextLength, uint hashId, byte* message, nuint messageLength);

    [LibraryImport(Library)]
    public static partial int falcon_verify_batch(BatchItem* items, nuint count, byte* results, uint workers);

    public static void Check(int status)
    {
        if (status != 0)
        {
            throw new FalconException((Status)status);
        }
    }
}

/// <summary>Caller storage of a decoded key, 8-byte aligned; a signing key is wiped before it is freed.</summary>
internal sealed unsafe class Storage : SafeHandle
{
    private readonly bool secret;

    public Storage(nuint size, bool secret) : base(IntPtr.Zero, true)
    {
        Size = size;
        this.secret = secret;
        SetHandle((IntPtr)NativeMemory.AlignedAlloc(size, Native.StorageAlignment));
    }

    public nuint Size { get; }

    public void* Pointer => (void*)handle;

    public override bool IsInvalid => handle == IntPtr.Zero;

    protected override bool ReleaseHandle()
    {
        if (secret)
        {
            Native.falcon_signing_key_clear((void*)handle, Size);
        }
        NativeMemory.AlignedFree((void*)handle);
        return true;
    }
}
