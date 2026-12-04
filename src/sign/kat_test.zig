const std = @import("std");
const params = @import("../params.zig");
const hash = @import("../hash.zig");
const SigningKey = @import("../sign.zig").SigningKey;

const Shake256 = std.crypto.hash.sha3.Shake256;
const Sha3_256 = std.crypto.hash.sha3.Sha3_256;

const signing_keys = @embedFile("testdata/signing_keys.bin");
const kat_signatures = @embedFile("testdata/kat_signatures.bin");
const extra_signatures = @embedFile("testdata/extra_signatures.bin");
const vectors_per_degree: u32 = 10;

/// SHA3-256(signing key || verifying key || signature) for each (logn, j), logn = 2..10.
const kat_digests = [9][vectors_per_degree]*const [64]u8{
    .{
        "d4bb8ac8fa02ca916ace37586269218ded12afcfbacc290a142274661ef9e784",
        "3565c014785b035c2442a93a06c5e9105b895b34ba92d7958a5683d0d9ce29f5",
        "a7a38eaef6b8f43aa39913bac0d8c762c461d61cba2e81f06a1be0f6e2d537e0",
        "53f44db3f24a3ecf59124fbc2bbaf8bc08160e648fb30b0eb8c5f402f8cac536",
        "e63e7f053f6a072f5207b3996e8bdd12def03813d9b217d22a9cd96726f104a0",
        "e53cc18f683951db780d1e68a519d955d9015ff4d94ce42ec8a8d980511aa373",
        "ae6dfaab6db4ad836bc42cfe58344d3e3d0f9d4968f1d243ba38183ca1409730",
        "64a376800ae2bf5090ec1e50b9bc1cb5e2ffdca84a4304d5757794a76324c108",
        "71b39bb48de89f402d5c048cd2f38bdd27bb7720111f6ae88897f6af84f8fdcb",
        "490fb34bfd84adaa504c23dfeb9a621c7b4daab147856c877fae3ad7ba2b3d1f",
    },
    .{
        "b8ab12d83bd3e559bb1df1c256fa0a77722c3cf7326efbf6dcd0b92ceeed5e16",
        "af5f98191865ddde1bd8f13a065e5b4595bbb721253d10970b240eaa040a0943",
        "a5c08cbd9d776e330e63e91c8e2948b8a411a3f53e86b52a76e67b3ffcf48f55",
        "46d348a1ed975891db62de10ccf48f968f19ff28fb23c4b43a94abec90ca2147",
        "f11171b1598f5c387faba115823b1d78b24147e21d1e7acd0f63d8de784d46e8",
        "e35f94986445b13da057236c2f51d45d76c2477c8957c34b52f7863cbdf2f45a",
        "efebe6c9dc58d702a0a3e9773461ea6f95888fd2e569b1fbf4a6937e99d7e542",
        "5747a79febfdc0402a1f3c4d11f437bcdd284c210d370e55fc5878a65b671189",
        "f4d5a288dc21973dd0929a91cecc392dd385a702acf1e635100a3130cf437997",
        "f93ec3e9e8edc3ad1ced06f2b83741b2afc77248049b617e0e14a5171669dea7",
    },
    .{
        "137514e7bb1f150426d66f3dd64b26d26272f225d4926e185b7a2dbe9d421460",
        "0dd3bdf334a1379381d9123d9c3c05b5280759c65c99ed81a46df2b0af1320af",
        "c5ffeba6ea3b630701a32a9a6e3e736dcd32ce8394edf855bb81a433daa3f188",
        "3e911daa7655073d9987221f7eeb45c3336bd8aad2909de431c9a5cbd2dc33e6",
        "4fff7e334de3dc4c442aa6953713cbc2a8bd4f1c67eb3ee02a06789a88d2e790",
        "04c12dcd4fcc512097bec078464b1370aba0fa7cd0ab11352ec4e76c64f9cada",
        "b5f62f1d82c76055fc7cd846a54d7f39bb2c0f74ee55e1c2d98b82ee10d076fa",
        "44953161d2d0b6227d3f55730d1034a138c58e8800541fc30346e3c7627eb696",
        "d8d23052ac3f14133b5fa886da8aede2dfe5ce8aca270e65b23688889ea1b821",
        "456772f7f182f3b241a17f4b2482efac038955d76dabceb49562fa6e62ad5d95",
    },
    .{
        "49151dcac636c59c55930e91a11292426718147fcaf896228bfb690c662d78e2",
        "34dcc0e9699691dff61a72881f04484b333954e3c8de319ce890c47456559f48",
        "73184939665019b4fdfb2de0af502ad3ef4b1f13472d7aa1c739064b074debbf",
        "264f5aa8556e0ae4b11027565e44ac47a52788cd80ed030e1b0e9f758eafd84a",
        "3f5bac7c84a1351c060bb4ee49b957e2a936c9314a75d2f9c06051dea294f407",
        "8b5d3a6f387e1187a500ab55648eb07a7e495a0ae97e7d031a667eca36c11e87",
        "bd6a11ed412ce3c1f7b41763c20cc1f9335b2a5a58be4ea3ecc8943fd698d2a9",
        "3f75f78c35123a4ea85afaa4c4035ee7c56b0ace01cc1c647c84df007dc38aee",
        "8e5e0653c3f087c0c1a608edf03962230efb963d0e00254ce29950905ebb2e50",
        "8938c6f1d88d63f4726363aeb82d91ecaeb058c1c9f8697166d97b2d33fcd78d",
    },
    .{
        "bbfc086cc6efe456483d80ed130fa3cf468ca927f2f98e0275976fb978034c53",
        "963e9ea43d0733cf4e735d6b85baa32d5a5071442053adf3cf711ee76f8fc0a2",
        "f03c8f8bd2fbbf434c7adb880befdf87aad135bcf933ff3fef1f72ee7518c120",
        "e8d5ccc73b73c2bd78748fcdccdb8bae5fcbd9872b343a41c45b1af04a56487c",
        "674bf0c4e6c0ab53019d0d27564dc25c8c515e1e1306c5512cc4bbf922aa5f6a",
        "22f274014a72d463ed078b729819ac2f4dc5163271731526ea1fca836afb418a",
        "5ae920ac2ca2ced3f0da1292e1a645f5c6a4a78258c207a83b39668ae1556b25",
        "ba169240a38b209cd482137269f0c33cca98e3bd181c576e1523bd5b3306207e",
        "f5ad4fc07a56f20232bd3d51f6c386f93f152fde088e3d545c24da012b893e42",
        "3dcdc145e4c8466e80f19f06bd59ff5d4dc0ad299b6b0d1ee7b78688c41367c7",
    },
    .{
        "2e590e99833785ee67b7fa004c3b4525f1f77a89d938f9ed38f2b718c331bda8",
        "134537a6a183db2eb232fe2b8f6accf474d34759dfe86bb2ffec669a77dd7a14",
        "471e4f121374d2c25c714865a3960bee910dcb50e3e8645c1f54f4c3e22fb186",
        "48153c04b97c4a3507602db294d8abbebeed34fa87ce7eabcadfc441d69288ad",
        "4f9c6703595b5f77ff6048e270cf4c4ae73a82e65f227edba91f7e84022eb5c0",
        "c8ffe0bce23744ed41933402dc5b9e6416086b129924b171af0d47b2aeb5a5b9",
        "bd7c4187b36bd31ec677e4db4feff6d60511aee7d9716b78e3159aa322168a70",
        "a5b70aa436c3cdff9d1c69a0a9825c505be0775ead0b45608b368df9b4c429af",
        "fc6c1c552ecc836b11f7beb2cb5613254d13de4c0930e234002a3b6418717077",
        "76c61e7f16492c22832057af120a39437deb748c199da5c2404bb4a363c76e1f",
    },
    .{
        "7c186bbfd1376de1d14e5c9c44fd41183b6cf7d6988e904d14bb977c31519302",
        "5fd57dd9530835813e59a3cce2879554be6df4067717426a4dd7efec4c8c731e",
        "62c592885e4c385766b797e47198a08aa29878d602deeecb143cfb9e3065de8c",
        "2d1a8b654a6100b6e7e238d709f4a95088a2c4b315545ff4ddcb38905f7dbf88",
        "2798f70186b541ea96c3c2adeee96c3266dcc324038bed22c3156931335beca0",
        "06aa91f4ff9a4bd75e7fb87b9a4f766bd3391b34e813ab46bfaa3b108292bdaf",
        "29f0421ae8739fb73c832cb17baef2aea39ac12216028daf9334c08e7f6a23fd",
        "486efe575fc0bafeac5b048da3b12280de402a66d304d2118ee2039fe206519a",
        "954ad7d6cc89cb7066358ea82f14ab944d62212fbb63f53bdc0ac2b8ff57cbc3",
        "c4141cebcb947e3dd702be708ce41eb20d2127719f404d476bc0945a6c5a79dd",
    },
    .{
        "71009cd3bc68f5061608ab541e9ae27ba0263c42fad97c112825075176d539d0",
        "70d8e2492da097f5407459eb9e3d58697855984e305032973a49709d208ddf1d",
        "91807eec4fc11be204e0bb48d6cc5968dd4dd4e1e886370ddb0c95458d9b68f0",
        "ded7d5c6392f0e16926a8e535b3bdb8b0fb4dc6dfd108ce8229c8ce6a378e965",
        "7c6a265c4b6732dccbb2fcc872be4546709285f8ed13902d7adfef2fb006d513",
        "c4afc6d00b2560fe567a1fab088d8b5e35774d4154a638fc5e4a10cc587aa798",
        "e3a0d6f8aba1c5658e053234fa0526f0d6c05f33fece73965871376a1f9039fc",
        "56d822207747b7c8bd47914482d63609e303bfa380b795b9f0f74cc0728ed040",
        "4021a79b26e2b5ad8603b1ec203a0de7177bbb2c4f7e046be5438842dcef30ad",
        "2ecca13d10dc658e0915bc42a8687d2aa7605c8670a2ca5c67e480487eaa0281",
    },
    .{
        "51bec3b8ca2565a94b2f1ad7bdc5f3844170495f235b8ea87fdae7e6d3b9dcb6",
        "abed632dec978f230f17e1c9059e36a7f0edfbaac2969ee75100421ea3346446",
        "83868908f2f89ee85a4e869b3d040de1f040e0dfa2e8cdabff00f0a2a2e8c120",
        "66f11c38b7f787bd66cd00ec62f3f2af622b81274a4dbe9462025b8d757710e1",
        "65602b1692abe97e845e41589d21927732f71c36ef1c888d155a15708b7b60e4",
        "95539caec65ac9a9ce23175168af914b905165b8f72c4d700f61b0b746683b11",
        "3a9632ee72a09704519eadea4b3688289c644f17105d29997d3555d21a428c7b",
        "b32a4019b5e5f802d4b61c751b99c58ffdee5adbf8cb97dc59c480756aa0a4f7",
        "439a026581a9472bf11b9f62389a066291b9a4ca789877ee2a44c9c6b5ca9852",
        "37b7f34cd910edc8b53b5302af4e2ff60192a396fe6c44fe8140a0ce0be04888",
    },
};

/// SHA3-256 of 64 concatenated signatures made with the first key of each degree, logn = 2..10.
const bulk_digests = [9]*const [64]u8{
    "76de4e4da47172741bf1d124c7a4ddda5e6c637051e8d7e19b22ef59cc4ef0ee",
    "b76743feae01b961ac046d16a366c8ba55e5683f34f49bccbbce80161c4e1e4d",
    "733aff620df24986afbf5c63e229aa82d57ca47c86d5d6c5085f04f514f6afa5",
    "ae24683608bdca317f02f0f9a124003d00f2e85157a6f4adb76ad1c7a8e95d4b",
    "d9d98c707f04de014fb7bf23d30e4c785fa7d1b9511ef1e9e332e089974e354d",
    "3f104ddfa7f199e45712cc8c9e780bd8a0d231af839b5c9f916d8c0f6b6b33e1",
    "3e3e301fff8793d5a3f88a61b9e5433992cfe8deecf658cdde26064b2daa5a18",
    "002c4df38a9ccb45a97c417dd0a37981f9b0c3acc9be741a4234c51a64f9f222",
    "f6a8eda5a92916a82cd6eeba7d3198759226ce865dd080431506e4e44493217b",
};

var key: SigningKey = undefined;

const Vector = struct {
    logn: u32,
    index: u32,
    signing_key: []const u8,
};

const VectorIterator = struct {
    logn: u32 = params.logn_min,
    index: u32 = 0,
    offset: usize = 0,

    fn next(self: *VectorIterator) ?Vector {
        if (self.logn > params.logn_max) return null;
        const size = params.signingKeySize(self.logn);
        const vector: Vector = .{
            .logn = self.logn,
            .index = self.index,
            .signing_key = signing_keys[self.offset..][0..size],
        };
        self.offset += size;
        self.index += 1;
        if (self.index == vectors_per_degree) {
            self.index = 0;
            self.logn += 1;
        }
        return vector;
    }
};

fn expectDigest(expected_hex: *const [64]u8, actual: *const [32]u8) !void {
    var expected: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, expected_hex);
    try std.testing.expectEqualSlices(u8, &expected, actual);
}

test "fn-dsa known-answer vectors, logn 2 to 10, raw and SHA3-256 pre-hashed" {
    var iterator: VectorIterator = .{};
    var signature_offset: usize = 0;
    var count: usize = 0;
    while (iterator.next()) |vector| : (count += 1) {
        const index_bytes: [4]u8 = @bitCast(std.mem.nativeToLittle(u32, vector.index));
        var shake = Shake256.init(.{});
        shake.update(&.{@intCast(vector.logn)});
        shake.update(&index_bytes);
        var keygen_seed: [32]u8 = undefined;
        var randomness: [40]u8 = undefined;
        shake.squeeze(&keygen_seed);
        shake.squeeze(&randomness);

        try key.init(vector.signing_key);
        try std.testing.expectEqual(vector.logn, key.degreeLog());
        var verifying_key: [params.verifyingKeySize(params.logn_max)]u8 = undefined;
        const verifying = verifying_key[0..key.verifyingKeyLength()];
        try key.toVerifyingKey(verifying);
        var hashed_verifying_key: [params.hashed_key_size]u8 = undefined;
        hash.hashVerifyingKey(verifying, &hashed_verifying_key);
        try std.testing.expectEqualSlices(u8, &key.hashed_verifying_key, &hashed_verifying_key);

        var signature_buffer: [params.signatureSize(params.logn_max)]u8 = undefined;
        const signature = signature_buffer[0..key.signatureLength()];
        if (vector.index & 1 == 0) {
            try key.sign(&randomness, "domain", .raw, "message", signature);
        } else {
            var prehash: [32]u8 = undefined;
            Sha3_256.hash("message", &prehash, .{});
            try key.sign(&randomness, "domain", .sha3_256, &prehash, signature);
        }
        try std.testing.expectEqualSlices(u8, kat_signatures[signature_offset..][0..signature.len], signature);
        signature_offset += signature.len;

        var digest: [32]u8 = undefined;
        var sha3 = Sha3_256.init(.{});
        sha3.update(vector.signing_key);
        sha3.update(verifying);
        sha3.update(signature);
        sha3.final(&digest);
        try expectDigest(kat_digests[vector.logn - params.logn_min][vector.index], &digest);
    }
    try std.testing.expectEqual(@as(usize, 90), count);
    try std.testing.expectEqual(kat_signatures.len, signature_offset);
}

test "oracle vectors with contexts and messages of varied lengths" {
    var iterator: VectorIterator = .{};
    var signature_offset: usize = 0;
    var stream_buffer: [40 + 9 * 28 + 1 + 9 * 100 + 10]u8 = undefined;
    while (iterator.next()) |vector| {
        const context_length = vector.index * 28;
        const message_length = 1 + vector.index * 100 + vector.logn;
        const stream = stream_buffer[0 .. 40 + context_length + message_length];
        var shake = Shake256.init(.{});
        shake.update("extra");
        shake.update(&.{ @intCast(vector.logn), @intCast(vector.index) });
        shake.squeeze(stream);
        const randomness = stream[0..40];
        const context = stream[40..][0..context_length];
        const message = stream[40 + context_length ..];

        try key.init(vector.signing_key);
        var signature_buffer: [params.signatureSize(params.logn_max)]u8 = undefined;
        const signature = signature_buffer[0..key.signatureLength()];
        if (vector.index % 3 == 1) {
            var prehash: [32]u8 = undefined;
            Sha3_256.hash(message, &prehash, .{});
            try key.sign(randomness, context, .sha3_256, &prehash, signature);
        } else {
            try key.sign(randomness, context, .raw, message, signature);
        }
        try std.testing.expectEqualSlices(u8, extra_signatures[signature_offset..][0..signature.len], signature);
        signature_offset += signature.len;
    }
    try std.testing.expectEqual(extra_signatures.len, signature_offset);
}

test "64 signatures per degree with one key match the oracle digest" {
    var iterator: VectorIterator = .{};
    while (iterator.next()) |vector| {
        if (vector.index != 0) continue;
        try key.init(vector.signing_key);
        var all = Sha3_256.init(.{});
        var counter: u32 = 0;
        while (counter < 64) : (counter += 1) {
            const counter_bytes: [4]u8 = @bitCast(std.mem.nativeToLittle(u32, counter));
            var randomness: [40]u8 = undefined;
            var shake = Shake256.init(.{});
            shake.update("bulk");
            shake.update(&.{@intCast(vector.logn)});
            shake.update(&counter_bytes);
            shake.squeeze(&randomness);
            const message = "bulk message " ++ [_]u8{0} ** 4;
            var message_buffer = message.*;
            @memcpy(message_buffer[13..17], &counter_bytes);
            var signature_buffer: [params.signatureSize(params.logn_max)]u8 = undefined;
            const signature = signature_buffer[0..key.signatureLength()];
            try key.sign(&randomness, "", .raw, &message_buffer, signature);
            all.update(signature);
        }
        var digest: [32]u8 = undefined;
        all.final(&digest);
        try expectDigest(bulk_digests[vector.logn - params.logn_min], &digest);
    }
}

test "malformed inputs are rejected" {
    var iterator: VectorIterator = .{};
    const vector = iterator.next().?;
    try std.testing.expectError(error.InvalidSigningKey, key.init(vector.signing_key[0 .. vector.signing_key.len - 1]));
    var corrupted: [params.signingKeySize(params.logn_min)]u8 = undefined;
    @memcpy(&corrupted, vector.signing_key);
    corrupted[0] = 0x40 | params.logn_min;
    try std.testing.expectError(error.InvalidSigningKey, key.init(&corrupted));
    try key.init(vector.signing_key);
    const randomness = [_]u8{0} ** 40;
    var signature: [params.signatureSize(params.logn_min)]u8 = undefined;
    try std.testing.expectError(error.InvalidSignatureLength, key.sign(&randomness, "", .raw, "m", signature[1..]));
    const long_context = [_]u8{0} ** 256;
    try std.testing.expectError(error.ContextTooLong, key.sign(&randomness, &long_context, .raw, "m", &signature));
    var verifying_key: [3]u8 = undefined;
    try std.testing.expectError(error.InvalidVerifyingKeyLength, key.toVerifyingKey(&verifying_key));
}
