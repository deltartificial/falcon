using System.Security.Cryptography;

namespace Falcon.Tests;

public class ApiTests
{
    private static readonly byte[] Message = "message"u8.ToArray();

    [Theory]
    [InlineData(Degree.Falcon512)]
    [InlineData(Degree.Falcon1024)]
    public void RoundTrip(Degree degree)
    {
        var (signingKey, verifyingKey) = SigningKey.Generate(degree);
        using var _ = signingKey;
        Assert.Equal((degree, degree), (signingKey.Degree, verifyingKey.Degree));
        Assert.Equal(degree.VerifyingKeySize(), verifyingKey.ToArray().Length);
        Assert.Equal(verifyingKey, signingKey.GetVerifyingKey());
        using var decoded = new SigningKey(signingKey.ToArray());
        var signature = decoded.Sign(Message, "context"u8);
        Assert.Equal(degree.SignatureSize(), signature.Length);
        Assert.True(verifyingKey.Verify(signature, Message, "context"u8));
        Assert.True(new VerifyingKey(verifyingKey.ToArray()).Verify(signature, Message, "context"u8));
        var digest = SHA256.HashData(Message);
        Assert.True(verifyingKey.Verify(signingKey.Sign(digest, default, HashId.Sha256), digest, default, HashId.Sha256));
        var mu = new byte[SigningKey.ExternalMuSize];
        Assert.True(verifyingKey.Verify(signingKey.Sign(mu, default, HashId.ExternalMu), mu, default, HashId.ExternalMu));
        var destination = new byte[degree.SignatureSize()];
        signingKey.Sign(destination, Message, default, HashId.Raw, new byte[SigningKey.RandomnessSize]);
        Assert.True(verifyingKey.Verify(destination, Message));
    }

    [Fact]
    public void Deterministic()
    {
        var seed = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
        var randomness = Enumerable.Range(0, 40).Select(value => (byte)value).ToArray();
        using var first = SigningKey.Generate(Degree.Falcon512, seed).SigningKey;
        using var second = SigningKey.Generate(Degree.Falcon512, seed).SigningKey;
        Assert.Equal(first.ToArray(), second.ToArray());
        Assert.Equal(first.Sign("m"u8, default, HashId.Raw, randomness).ToArray(),
            second.Sign("m"u8, default, HashId.Raw, randomness).ToArray());
    }

    [Fact]
    public void RejectedSignatures()
    {
        var (signingKey, verifyingKey) = SigningKey.Generate();
        using var _ = signingKey;
        var signature = signingKey.Sign(Message).ToArray();
        var altered = (byte[])signature.Clone();
        altered[altered.Length / 2] ^= 0x10;
        var other = SigningKey.Generate().VerifyingKey;
        Assert.False(verifyingKey.Verify(signature, "other"u8));
        Assert.False(verifyingKey.Verify(signature, Message, "x"u8));
        Assert.False(other.Verify(signature, Message));
        Assert.False(verifyingKey.Verify(altered, Message));
        Assert.False(verifyingKey.Verify(signature.AsSpan(1), Message));
        Assert.False(verifyingKey.Verify([], Message));
    }

    [Fact]
    public void BadArguments()
    {
        var (signingKey, verifyingKey) = SigningKey.Generate();
        using var _ = signingKey;
        var signature = signingKey.Sign(Message).ToArray();
        var longContext = new byte[256];
        AssertStatus(Status.ContextTooLong, () => verifyingKey.Verify(signature, Message, longContext));
        AssertStatus(Status.InvalidArgument, () => verifyingKey.Verify(signature, Message, default, (HashId)0x42));
        AssertStatus(Status.InvalidMessage, () => verifyingKey.Verify(signature, Message, default, HashId.ExternalMu));
        AssertStatus(Status.ContextTooLong, () => signingKey.Sign(Message, longContext));
        AssertStatus(Status.InvalidMessage, () => signingKey.Sign("short"u8, default, HashId.ExternalMu));
        AssertStatus(Status.BufferLength, () => signingKey.Sign(new byte[10], Message, default, HashId.Raw, new byte[40]));
        AssertStatus(Status.InvalidVerifyingKey, () => new VerifyingKey(verifyingKey.ToArray().AsSpan(1)));
        AssertStatus(Status.InvalidVerifyingKey, () => new VerifyingKey(new byte[Degree.Falcon512.VerifyingKeySize()]));
        AssertStatus(Status.InvalidSigningKey, () => new SigningKey(signingKey.ToArray().AsSpan(1)));
        var bad = signingKey.ToArray();
        bad[0] ^= 0xFF;
        AssertStatus(Status.InvalidSigningKey, () => new SigningKey(bad));
        Assert.Throws<ArgumentException>(() => signingKey.Sign(Message, default, HashId.Raw, new byte[39]));
        Assert.Throws<ArgumentException>(() => SigningKey.Generate(Degree.Falcon512, new byte[31]));
        Assert.Throws<ArgumentException>(() => SigningKey.GenerateEncoded(Degree.Falcon512, new byte[31]));
        Assert.Throws<ArgumentOutOfRangeException>(() => SigningKey.Generate((Degree)256));
    }

    [Fact]
    public void Disposed()
    {
        var (signingKey, _) = SigningKey.Generate();
        signingKey.Sign(Message);
        signingKey.Dispose();
        signingKey.Dispose();
        Assert.Throws<ObjectDisposedException>(() => signingKey.Sign(Message));
        Assert.Throws<ObjectDisposedException>(() => signingKey.ToArray());
    }

    [Fact]
    public void BatchEqualsOneByOne()
    {
        var items = new List<BatchItem>();
        foreach (var degree in new[] { Degree.Falcon512, Degree.Falcon1024 })
        {
            var (signingKey, verifyingKey) = SigningKey.Generate(degree);
            using var _ = signingKey;
            var other = SigningKey.Generate(degree).VerifyingKey;
            for (var index = 0; index < 4; index += 1)
            {
                var context = new byte[index];
                var message = RandomNumberGenerator.GetBytes(10 + index);
                var signature = signingKey.Sign(message, context).ToArray();
                var altered = (byte[])signature.Clone();
                altered[altered.Length / 2] ^= 0x10;
                items.AddRange(
                [
                    new(verifyingKey, signature, message, context),
                    new(verifyingKey, altered, message, context),
                    new(other, signature, message, context),
                    new(verifyingKey, signature, message, "wrong"u8.ToArray()),
                    new(verifyingKey, signature[1..], message, context),
                    new(verifyingKey, signature, message, context, HashId.ExternalMu),
                    new(verifyingKey, signature, message, new byte[256]),
                ]);
            }
        }
        var all = Enumerable.Repeat(items, 5).SelectMany(list => list).Take(300).ToList();
        var expected = all.Select(OneByOne).ToArray();
        Assert.Contains(true, expected);
        Assert.Contains(false, expected);
        foreach (var workers in new[] { 0, 1, 2, 7, 64 })
        {
            foreach (var count in new[] { 0, 1, 9, 100, all.Count })
            {
                Assert.Equal(expected[..count], VerifyingKey.VerifyBatch(all[..count], workers));
            }
        }
        using var batch = new Batch(all);
        Assert.Equal(all.Count, batch.Count);
        foreach (var workers in new[] { 0, 1, 3 })
        {
            Assert.Equal(expected, batch.Verify(workers));
        }
        batch.Dispose();
        Assert.Throws<ObjectDisposedException>(() => batch.Verify());
        using var empty = new Batch([]);
        Assert.Empty(empty.Verify());
    }

    private static bool OneByOne(BatchItem item)
    {
        try
        {
            return item.Key.Verify(item.Signature.Span, item.Message.Span, item.Context.Span, item.HashId);
        }
        catch (FalconException)
        {
            return false;
        }
    }

    private static void AssertStatus(Status status, Action action) =>
        Assert.Equal(status, Assert.Throws<FalconException>(action).Status);
}
