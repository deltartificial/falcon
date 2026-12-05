// The .NET harness of docs/BENCH.md: the FnDsa binding of bindings/dotnet (LibraryImport). Key generation
// returns the encoded keys (GenerateEncoded); batch verification verifies a Batch prepared once.
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using Falcon;

const int KeygenBatch = 1;
const int SignBatch = 16;
const int VerifyBatch = 128;
const int BatchItems = 512;
var message = "message"u8.ToArray();

int[] logns = [9, 10];
int iterations = 30, warmup = 3, threads = 0;
if (args.Length % 2 != 0) Fail("missing argument value");
for (var i = 0; i < args.Length; i += 2)
{
    var value = args[i + 1];
    switch (args[i])
    {
        case "--params":
            logns = value switch
            {
                "512" => [9],
                "1024" => [10],
                "all" => [9, 10],
                _ => Fail("--params is 512, 1024 or all"),
            };
            break;
        case "--iterations": iterations = int.Parse(value, CultureInfo.InvariantCulture); break;
        case "--warmup": warmup = int.Parse(value, CultureInfo.InvariantCulture); break;
        case "--threads": threads = int.Parse(value, CultureInfo.InvariantCulture); break;
        default: Fail($"unknown argument {args[i]}"); break;
    }
}
if (iterations < 1) Fail("--iterations is at least 1");

foreach (var logn in logns)
{
    var degree = logn == 9 ? Degree.Falcon512 : Degree.Falcon1024;
    var seed = new byte[SigningKey.SeedSize];
    for (var i = 0; i < seed.Length; i++) seed[i] = (byte)i;
    var (signingKey, verifyingKey) = SigningKey.Generate(degree, seed);
    var reference = signingKey.Sign(message, default, HashId.Raw, CounterBytes(40, 0)).ToArray();
    if (!verifyingKey.Verify(reference, message)) Fail("reference signature");

    long counter = 0;
    Emit("keygen", logn, KeygenBatch, 1, Sample(() =>
    {
        var start = Stopwatch.GetTimestamp();
        for (var i = 0; i < KeygenBatch; i++)
        {
            SigningKey.GenerateEncoded(degree, CounterBytes(32, counter++));
        }
        return Nanoseconds(start);
    }));

    counter = 0;
    var signature = new byte[degree.SignatureSize()];
    Emit("sign", logn, SignBatch, 1, Sample(() =>
    {
        var start = Stopwatch.GetTimestamp();
        for (var i = 0; i < SignBatch; i++)
        {
            signingKey.Sign(signature, message, default, HashId.Raw, CounterBytes(40, counter++));
        }
        var elapsed = Nanoseconds(start);
        if (!verifyingKey.Verify(signature, message)) Fail("sign");
        return elapsed;
    }), Fnv1a(reference).ToString("x8", CultureInfo.InvariantCulture));

    Emit("verify", logn, VerifyBatch, 1, Sample(() =>
    {
        var start = Stopwatch.GetTimestamp();
        for (var i = 0; i < VerifyBatch; i++)
        {
            if (!verifyingKey.Verify(reference, message)) Fail("verify");
        }
        return Nanoseconds(start);
    }));

    var items = new BatchItem[BatchItems];
    for (var i = 0; i < BatchItems; i++)
    {
        var itemMessage = CounterBytes(8, i);
        var itemSignature = signingKey.Sign(itemMessage, default, HashId.Raw, CounterBytes(40, i)).ToArray();
        items[i] = new BatchItem(verifyingKey, itemSignature, itemMessage);
    }
    using var batch = new Batch(items);
    Emit("batch-verify", logn, BatchItems, threads, Sample(() =>
    {
        var start = Stopwatch.GetTimestamp();
        var results = batch.Verify(threads);
        var elapsed = Nanoseconds(start);
        if (!results.All(valid => valid)) Fail("batch-verify");
        return elapsed;
    }));
    signingKey.Dispose();
}

long[] Sample(Func<long> body)
{
    var samples = new long[iterations];
    for (var i = 0; i < warmup + iterations; i++)
    {
        var elapsed = body();
        if (i >= warmup) samples[i - warmup] = elapsed;
    }
    return samples;
}

void Emit(string op, int logn, int batch, int opThreads, long[] samples, string? check = null)
{
    Array.Sort(samples);
    var n = samples.Length;
    var middle = n % 2 == 1 ? samples[n / 2] : (samples[n / 2 - 1] + samples[n / 2]) / 2.0;
    var median = middle / batch;
    var line = string.Format(CultureInfo.InvariantCulture,
        "{{\"lang\":\"dotnet\",\"op\":\"{0}\",\"logn\":{1},\"iterations\":{2},\"batch\":{3},\"threads\":{4}," +
        "\"median_ns\":{5:F1},\"min_ns\":{6:F1},\"ops_per_s\":{7:F1}",
        op, logn, iterations, batch, opThreads, median, (double)samples[0] / batch, 1e9 / median);
    if (check is not null) line += $",\"check\":\"{check}\"";
    Console.WriteLine(line + "}");
}

static long Nanoseconds(long start) => (long)((Stopwatch.GetTimestamp() - start) * (1e9 / Stopwatch.Frequency));

static byte[] CounterBytes(int size, long counter)
{
    var bytes = new byte[size];
    BinaryPrimitives.WriteInt64LittleEndian(bytes, counter);
    return bytes;
}

static uint Fnv1a(byte[] bytes)
{
    var state = 0x811c9dc5u;
    foreach (var b in bytes) state = (state ^ b) * 0x01000193u;
    return state;
}

static int[] Fail(string what)
{
    Console.Error.WriteLine($"bench-dotnet: {what}");
    Environment.Exit(1);
    return [];
}
