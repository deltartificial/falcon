using Falcon;

var seed = new byte[32];
Array.Fill(seed, (byte)42);
var (signingKey, verifyingKey) = SigningKey.Generate(Degree.Falcon512, seed);
using (signingKey)
{
    Signature signature = signingKey.Sign("message"u8, "context"u8);
    if (!verifyingKey.Verify(signature, "message"u8, "context"u8)) throw new Exception("signature rejected");
    if (verifyingKey.Verify(signature, "other"u8, "context"u8)) throw new Exception("another message verified");
}
Console.WriteLine(".NET: keygen, sign and verify ok");
