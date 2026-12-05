namespace Falcon.Tests;

// SHA3-256 and SHAKE256 (FIPS 202), which .NET offers only where the OS does (not on macOS).
internal static class Keccak
{
    private const int Rate = 136;

    private static readonly ulong[] RoundConstants =
    [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ];

    private static readonly int[] Rotations =
        [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];

    public static byte[] Sha3_256(byte[] data) => Sponge(data, 0x06, 32);

    public static byte[] Shake256(int length, params byte[][] parts) => Sponge(parts.SelectMany(part => part).ToArray(), 0x1F, length);

    private static byte[] Sponge(byte[] data, byte suffix, int length)
    {
        var state = new ulong[25];
        var padded = new byte[(data.Length / Rate + 1) * Rate];
        data.CopyTo(padded, 0);
        padded[data.Length] ^= suffix;
        padded[^1] ^= 0x80;
        for (var offset = 0; offset < padded.Length; offset += Rate)
        {
            for (var lane = 0; lane < Rate / 8; lane += 1)
            {
                state[lane] ^= BitConverter.ToUInt64(padded, offset + lane * 8);
            }
            Permute(state);
        }
        var output = new byte[length];
        for (var offset = 0; ; offset += Rate)
        {
            for (var lane = 0; lane < Rate / 8; lane += 1)
            {
                var bytes = BitConverter.GetBytes(state[lane]);
                for (var index = 0; index < 8; index += 1)
                {
                    if (offset + lane * 8 + index == length)
                    {
                        return output;
                    }
                    output[offset + lane * 8 + index] = bytes[index];
                }
            }
            Permute(state);
        }
    }

    private static void Permute(ulong[] a)
    {
        var b = new ulong[25];
        var c = new ulong[5];
        foreach (var constant in RoundConstants)
        {
            for (var x = 0; x < 5; x += 1)
            {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }
            for (var x = 0; x < 5; x += 1)
            {
                var d = c[(x + 4) % 5] ^ ulong.RotateLeft(c[(x + 1) % 5], 1);
                for (var y = 0; y < 25; y += 5)
                {
                    a[x + y] ^= d;
                }
            }
            for (var x = 0; x < 5; x += 1)
            {
                for (var y = 0; y < 5; y += 1)
                {
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = ulong.RotateLeft(a[x + 5 * y], Rotations[x + 5 * y]);
                }
            }
            for (var x = 0; x < 5; x += 1)
            {
                for (var y = 0; y < 25; y += 5)
                {
                    a[x + y] = b[x + y] ^ (~b[(x + 1) % 5 + y] & b[(x + 2) % 5 + y]);
                }
            }
            a[0] ^= constant;
        }
    }
}
