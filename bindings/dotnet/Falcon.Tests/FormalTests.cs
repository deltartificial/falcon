namespace Falcon.Tests;

/// <summary>
/// The conformance vectors of the Lean model (vectors/formal, see vectors/README.md): every verdict of the
/// Falcon-512 and Falcon-1024 files. An error (FalconException) is a rejection.
/// </summary>
public class FormalTests
{
    [Theory]
    [InlineData(9)]
    [InlineData(10)]
    public void FormalVectors(int logn)
    {
        var lines = File.ReadAllLines(Path.Combine(VectorTests.Vectors, "formal", $"logn{logn}.txt"));
        var accepted = 0;
        foreach (var line in lines)
        {
            var fields = line.Split(' ');
            Assert.Equal(10, fields.Length);
            var result = Verdict(fields);
            Assert.True(result == (fields[1] == "accept"), $"logn {logn} {fields[0]}");
            accepted += result ? 1 : 0;
        }
        Assert.InRange(accepted, 1, lines.Length - 1);
    }

    private static byte[] Field(string text) => text == "-" ? [] : Convert.FromHexString(text);

    private static bool Verdict(string[] fields)
    {
        try
        {
            var key = new VerifyingKey(Field(fields[6]));
            return key.Verify(Field(fields[7]), Field(fields[9]), Field(fields[8]), (HashId)Convert.ToUInt32(fields[5], 16));
        }
        catch (FalconException)
        {
            return false;
        }
    }
}
