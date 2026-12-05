using System.Text;

namespace Falcon.Tests;

public class VectorTests
{
    private const int VectorsPerDegree = 10;
    private const int BulkSignatures = 64;
    private static readonly byte[] Domain = "domain"u8.ToArray();
    internal static readonly string Vectors = FindVectors();

    public static TheoryData<Degree> Degrees => [Degree.Falcon512, Degree.Falcon1024];

    [Theory]
    [MemberData(nameof(Degrees))]
    public void Keygen(Degree degree)
    {
        foreach (var row in Rows("keygen.txt", degree))
        {
            var (signingKey, verifyingKey) = SigningKey.Generate(degree, KnownAnswerStream(degree, int.Parse(row[1]))[..32]);
            Assert.Equal(row[2], Convert.ToHexStringLower(signingKey.ToArray()));
            Assert.Equal(row[3], Convert.ToHexStringLower(verifyingKey.ToArray()));
            var encoded = SigningKey.GenerateEncoded(degree, KnownAnswerStream(degree, int.Parse(row[1]))[..32]);
            Assert.Equal(row[2], Convert.ToHexStringLower(encoded.SigningKey));
            Assert.Equal(row[3], Convert.ToHexStringLower(encoded.VerifyingKey));
        }
    }

    [Theory]
    [MemberData(nameof(Degrees))]
    public void Verify(Degree degree)
    {
        foreach (var row in Rows("verify.txt", degree))
        {
            var (hashId, message) = KnownAnswerMessage(int.Parse(row[1]));
            var key = new VerifyingKey(Convert.FromHexString(row[2]));
            var signature = Convert.FromHexString(row[3]);
            Assert.True(key.Verify(signature, message, Domain, hashId));
            Assert.False(key.Verify(signature, "other"u8, Domain, hashId));
        }
    }

    [Theory]
    [MemberData(nameof(Degrees))]
    public void KnownAnswers(Degree degree)
    {
        var signingKeys = File.ReadAllBytes(Path.Combine(Vectors, "signing_keys.bin"));
        var signatures = File.ReadAllBytes(Path.Combine(Vectors, "kat_signatures.bin"));
        var extras = File.ReadAllBytes(Path.Combine(Vectors, "extra_signatures.bin"));
        foreach (var row in Rows("kat.txt", degree))
        {
            var index = int.Parse(row[1]);
            var stream = KnownAnswerStream(degree, index);
            var (signingKey, verifyingKey) = SigningKey.Generate(degree, stream[..32]);
            using var _ = signingKey;
            Assert.Equal(Tail(signingKeys, degree, index, DegreeExtensions.SigningKeySize), signingKey.ToArray());
            var (hashId, message) = KnownAnswerMessage(index);
            var signature = signingKey.Sign(message, Domain, hashId, stream[32..]).ToArray();
            Assert.Equal(Tail(signatures, degree, index, DegreeExtensions.SignatureSize), signature);
            var digest = Keccak.Sha3_256([.. signingKey.ToArray(), .. verifyingKey.ToArray(), .. signature]);
            Assert.Equal(row[2], Convert.ToHexStringLower(digest));
            Assert.Equal(Tail(extras, degree, index, DegreeExtensions.SignatureSize), ExtraSignature(signingKey, index));
        }
    }

    [Theory]
    [MemberData(nameof(Degrees))]
    public void Bulk(Degree degree)
    {
        using var signingKey = SigningKey.Generate(degree, KnownAnswerStream(degree, 0)[..32]).SigningKey;
        var signatures = new List<byte>();
        for (var counter = 0; counter < BulkSignatures; counter += 1)
        {
            var counterBytes = BitConverter.GetBytes((uint)counter);
            var randomness = Keccak.Shake256(40, "bulk"u8.ToArray(), [(byte)degree.Logn()], counterBytes);
            signatures.AddRange(signingKey.Sign([.. "bulk message "u8, .. counterBytes], default, HashId.Raw, randomness).ToArray());
        }
        Assert.Equal(Rows("bulk.txt", degree)[0][1], Convert.ToHexStringLower(Keccak.Sha3_256([.. signatures])));
    }

    private static string FindVectors()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            var vectors = Path.Combine(directory.FullName, "vectors");
            if (File.Exists(Path.Combine(vectors, "kat.txt")))
            {
                return vectors;
            }
        }
        throw new DirectoryNotFoundException("vectors/ not found above " + AppContext.BaseDirectory);
    }

    private static List<string[]> Rows(string name, Degree degree) =>
        File.ReadAllLines(Path.Combine(Vectors, name))
            .Select(line => line.Split(' '))
            .Where(fields => fields[0] == degree.Logn().ToString())
            .ToList();

    private static byte[] KnownAnswerStream(Degree degree, int index) =>
        Keccak.Shake256(32 + 40, [(byte)degree.Logn()], BitConverter.GetBytes((uint)index));

    private static (HashId, byte[]) KnownAnswerMessage(int index) =>
        index % 2 == 0 ? (HashId.Raw, "message"u8.ToArray()) : (HashId.Sha3_256, Keccak.Sha3_256("message"u8.ToArray()));

    // Item of a file of known answers for logn 2 to 10, where the two supported degrees come last.
    private static byte[] Tail(byte[] data, Degree degree, int index, Func<Degree, int> size)
    {
        var end = data.Length;
        if (degree == Degree.Falcon512)
        {
            end -= VectorsPerDegree * size(Degree.Falcon1024);
        }
        var start = end - (VectorsPerDegree - index) * size(degree);
        return data[start..(start + size(degree))];
    }

    private static byte[] ExtraSignature(SigningKey key, int index)
    {
        var logn = (byte)key.Degree.Logn();
        int contextLength = index * 28, messageLength = 1 + index * 100 + logn;
        var stream = Keccak.Shake256(40 + contextLength + messageLength, Encoding.ASCII.GetBytes("extra"), [logn, (byte)index]);
        var randomness = stream[..40];
        var context = stream[40..(40 + contextLength)];
        var message = stream[(40 + contextLength)..];
        return index % 3 == 1
            ? key.Sign(Keccak.Sha3_256(message), context, HashId.Sha3_256, randomness).ToArray()
            : key.Sign(message, context, HashId.Raw, randomness).ToArray();
    }
}
