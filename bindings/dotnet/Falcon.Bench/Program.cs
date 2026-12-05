// The calls of bindings/bench.c through the binding: sign and verify (decoded keys, "message",
// empty context, raw), best of 5 rounds after a warm-up, in microseconds per call.
using System.Diagnostics;
using Falcon;

const int Rounds = 5;
const int SignIterations = 2000;
const int VerifyIterations = 10000;

foreach (var degree in new[] { Degree.Falcon512, Degree.Falcon1024 })
{
    var (signingKey, verifyingKey) = SigningKey.Generate(degree, new byte[SigningKey.SeedSize]);
    using var _ = signingKey;
    var randomness = new byte[SigningKey.RandomnessSize];
    var message = "message"u8.ToArray();
    var signature = new byte[degree.SignatureSize()];
    double signBest = double.MaxValue, verifyBest = double.MaxValue;
    for (var round = 0; round <= Rounds; round += 1)
    {
        var watch = Stopwatch.StartNew();
        for (var index = 0; index < SignIterations; index += 1)
        {
            randomness[0] = (byte)index;
            randomness[1] = (byte)(index >> 8);
            signingKey.Sign(signature, message, default, HashId.Raw, randomness);
        }
        var sign = watch.Elapsed.TotalMicroseconds / SignIterations;
        watch.Restart();
        for (var index = 0; index < VerifyIterations; index += 1)
        {
            if (!verifyingKey.Verify(signature, message))
            {
                throw new InvalidOperationException("rejected");
            }
        }
        var verify = watch.Elapsed.TotalMicroseconds / VerifyIterations;
        if (round > 0)
        {
            signBest = Math.Min(signBest, sign);
            verifyBest = Math.Min(verifyBest, verify);
        }
    }
    Console.WriteLine($"Falcon-{(int)degree,-5} sign {signBest,7:F2} us   verify {verifyBest,6:F2} us");
}
