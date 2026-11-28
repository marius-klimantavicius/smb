using System.Security.Cryptography;
using Smb.Cryptography;

public sealed class CryptographyTests
{
    [Fact]
    public static void TestCmac()
    {
        var key = Hex("2b7e151628aed2a6abf7158809cf4f3c");
        var message = Hex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" +
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
        Span<byte> tag = stackalloc byte[AesCmac.TagSize];
        foreach (var (length, expected) in new (int, string)[]
        {
            (0, "bb1d6929e95937287fa37d129b756746"),
            (16, "070a16b46b4d4144f79bdd9dd04a287c"),
            (40, "dfa66747de9ae63030ca32611497c827"),
            (64, "51f0bebf7e3b9d92fc49741779363cfe"),
        })
        {
            AesCmac.HashData(key, message.AsSpan(0, length), tag);
            Equal(expected, tag, $"CMAC {length} bytes");
        }

        using var aesCmac = AesCmac.Create(key);
        Check(aesCmac.TagSize == 16 && aesCmac.BlockSize == 16, "Go AES CMAC sizes");
        aesCmac.AppendData(message.AsSpan(0, 16));
        aesCmac.GetCurrentHash(tag);
        Equal("070a16b46b4d4144f79bdd9dd04a287c", tag, "CMAC complete-block snapshot");
        aesCmac.AppendData(message.AsSpan(16, 3));
        aesCmac.AppendData(message.AsSpan(19, 21));
        aesCmac.GetCurrentHash(tag);
        Equal("dfa66747de9ae63030ca32611497c827", tag, "CMAC fragmented append");
        aesCmac.AppendData(message.AsSpan(40));
        aesCmac.GetCurrentHash(tag);
        Equal("51f0bebf7e3b9d92fc49741779363cfe", tag, "CMAC append after snapshot");

        using var des = TripleDES.Create();
        des.Key = "0123456789abcdefghijklmn"u8.ToArray();
        des.Mode = CipherMode.ECB;
        des.Padding = PaddingMode.None;
        using var desCmac = new Cmac(des.CreateEncryptor());
        Check(desCmac.TagSize == 8 && desCmac.BlockSize == 16, "Go Triple DES CMAC sizes");
        desCmac.AppendData("first part"u8);
        desCmac.GetCurrentHash(tag[..desCmac.TagSize]);
        Equal("30acfab7acc633d4", tag[..8], "Go Triple DES CMAC snapshot");
        desCmac.AppendData(", remainder"u8);
        desCmac.GetCurrentHash(tag);
        Equal("df92740094fc158c", tag[..8], "Go Triple DES CMAC continued");
        desCmac.Reset();
        desCmac.GetCurrentHash(tag);
        Equal("c39eeba97b249706", tag[..8], "Go Triple DES CMAC reset");
    }

    [Fact]
    public static void TestSignatures()
    {
        var sessionKey = Hex("726d4c454e63516446695457664e5042");
        var packet = Hex(
            "fe534d42400001000000000001007f00090000000000000003000000000000000000000000000000020000007bfba3f4" +
            "041393e756a048c9092c4e52dc7037190900000048000900a1073005a0030a0100");
        using var signer = new SmbSigner(SmbKeyDerivation.DeriveSigningKey(sessionKey));
        Check(signer.Verify(packet), "Go client TestSign fixture");
        packet[^1] ^= 0x80;
        Check(!signer.Verify(packet), "changed signature rejected");
        Check(signer.Verify(packet), "verification rewrites the signature field");
        var unsigned = new byte[64];
        signer.Sign(unsigned);
        Check(unsigned[16] == 0, "server signing preserves the flags");
        Check(signer.Verify(unsigned), "server signature roundtrip");
        Throws<ArgumentException>(() => signer.Sign(new byte[63]));
        Throws<ArgumentException>(() => signer.Verify(new byte[63]));
        Throws<ArgumentException>(() => new SmbSigner(new byte[24]));

        using var clientSigner = new SmbSigner("0123456789abcdef"u8, SmbSigningAlgorithm.HmacSha256);
        var clientPacket = new byte[65];
        Hex("fe534d42").CopyTo(clientPacket, 0);
        clientPacket[^1] = 0xff;
        clientSigner.SignClient(clientPacket);
        Equal("d124a9e227af714586714a92b2e0d04a", clientPacket.AsSpan(48, 16), "Go HMAC signature");
        Check(clientPacket[16] == 8 && clientSigner.Verify(clientPacket), "client signed flag and verification");
        clientSigner.SignClient(clientPacket);
        Check(!clientSigner.Verify(clientPacket), "client signing includes existing signature bytes");

        var bulkSigningKey = "0123456789abcdef"u8.ToArray();
        using var shared = new SmbSigner(bulkSigningKey);
        int[] sizes = [64, 65, 79, 80, 112, 127, 128, 129, 256, 4176, 4208, 4351, 4352, 4353, 8192, 8203, 16384, 16403];
        Parallel.For(0, sizes.Length * 4, iteration =>
        {
            var bytes = FixtureBytes(sizes[iteration % sizes.Length]);
            bytes[3] = (byte)iteration;
            bytes.AsSpan(48, 16).Clear();
            Span<byte> tag = stackalloc byte[16];
            AesCmac.HashData(bulkSigningKey, bytes, tag);
            shared.Sign(bytes);
            Check(tag.SequenceEqual(bytes.AsSpan(48, 16)), $"CMAC packet length {bytes.Length}");
            Check(shared.Verify(bytes), "shared signer resets its digest state");
        });
    }

    [Fact]
    public static void TestKeyDerivation()
    {
        var sessionKey = "0123456789abcdef"u8.ToArray();
        Equal("ca3928a6664e3cfdc87eef2dff7c78ac", SmbKeyDerivation.DeriveKey("foo"u8, "bar"u8, "baz"u8), "Go TestKDF");
        Equal("50c96cc98425483ebd6666750ae700ce", SmbKeyDerivation.DeriveServerEncryptionKey(sessionKey), "server out");
        Equal("f79b38257f299ce830a3faa8e29c4c8a", SmbKeyDerivation.DeriveServerDecryptionKey(sessionKey), "server in");
        Equal("f79b38257f299ce830a3faa8e29c4c8a", SmbKeyDerivation.DeriveClientEncryptionKey(sessionKey), "client out");
        Equal("50c96cc98425483ebd6666750ae700ce", SmbKeyDerivation.DeriveClientDecryptionKey(sessionKey), "client in");

        var hash = SmbPreauthentication.CreateClientHash();
        SmbPreauthentication.Update(hash, "negotiate"u8);
        SmbPreauthentication.Update(hash, "session setup"u8);
        Equal(
            "b24415cf17120b721ee3e8ddecec4b8fe7e1d3f611874b632424342a211611f48" +
            "3d7e3ca649612ddd8637824a3567883d7497ae60eff762ce9f7140ef736483f", hash, "client transcript hash");
        Equal("2de53606231b1d461e809ee8e5d430b4", SmbKeyDerivation.DeriveSmb311SigningKey(sessionKey, hash), "3.1.1 signing key");
        Equal("efabc2aa81173ddce4cba75b978606cc", SmbKeyDerivation.DeriveSmb311ClientEncryptionKey(sessionKey, hash), "3.1.1 client out");
        Equal("44f5b17911eb1dbe9d6b07732ac92fba", SmbKeyDerivation.DeriveSmb311ClientDecryptionKey(sessionKey, hash), "3.1.1 client in");

        hash = SmbPreauthentication.CreateServerHash();
        Check(hash.Length == SmbPreauthentication.HashSize && hash.All(value => value == 0), "server initial hash");
        SmbPreauthentication.Update(hash, "negotiate"u8);
        SmbPreauthentication.Update(hash, "session setup"u8);
        Equal(
            "b24415cf17120b721ee3e8ddecec4b8fe7e1d3f611874b632424342a211611f48" +
            "3d7e3ca649612ddd8637824a3567883d7497ae60eff762ce9f7140ef736483f", hash, "server transcript hash");
        Throws<ArgumentException>(() => SmbPreauthentication.Update(new byte[63], []));
    }

    [Fact]
    public static void TestTransforms()
    {
        var key = "0123456789abcdef"u8.ToArray();
        const ulong sessionId = 0x0123456789abcdef;
        var message = "encrypted SMB message payload"u8.ToArray();

        foreach (var (algorithm, expected) in new (SmbCipherAlgorithm, string)[]
        {
            (SmbCipherAlgorithm.Aes128Ccm,
                "fd534d4289590f8aceb0ce477b42f80a64a86efd303132333435363738396100000000001d00000000000100efcdab8967452301" +
                "aeada5a837a72755277d25ce372477701bc94f772bb9e9aed1fb6cfef5"),
            (SmbCipherAlgorithm.Aes128Gcm,
                "fd534d42f566c04949bced111798f9ac2914ad09303132333435363738396162000000001d00000000000100efcdab8967452301" +
                "072c6e89571059ec672324a9c6face96e5fb170f0f9b35621df31e1113"),
        })
        {
            using var cipher = new SmbTransformCipher(key, algorithm);
            var nonce = "0123456789ab"u8[..cipher.NonceSize].ToArray();
            var transform = cipher.Seal(message, sessionId, nonce);
            Equal(expected, transform, $"Go {algorithm} transform");
            var empty = cipher.Seal([], sessionId, nonce);
            Check(cipher.Open(empty).IsEmpty, $"server opens empty {algorithm} transform");
            if (algorithm == SmbCipherAlgorithm.Aes128Ccm)
            {
                var fallbackCiphertext = new byte[message.Length];
                var fallbackTag = new byte[16];
                using var fallback = CreateFallbackCcm(key, 11, 16);
                fallback.Encrypt(nonce, message, fallbackCiphertext, fallbackTag, transform.AsSpan(20, 32));
                Check(fallbackCiphertext.AsSpan().SequenceEqual(transform.AsSpan(52)), "fallback CCM ciphertext");
                Check(fallbackTag.AsSpan().SequenceEqual(transform.AsSpan(4, 16)), "fallback CCM tag");
                fallback.Decrypt(nonce, fallbackCiphertext, fallbackTag, fallbackCiphertext, transform.AsSpan(20, 32));
                Check(fallbackCiphertext.AsSpan().SequenceEqual(message), "fallback CCM in-place decryption");
                Equal(
                    "fd534d42c2ee46145c7d5796bc2f8b8b06a2c67c303132333435363738396100000000000000000000000100efcdab8967452301",
                    empty, "Go server empty CCM transform");
                var error = Throws<CryptographicException>(() => cipher.OpenClient(empty, sessionId));
                Check(error.Message == "cipher: incorrect ciphertext length given to CCM", "Go client rejects empty CCM transform");
            }
            else
                Check(cipher.OpenClient(empty, sessionId).Length == 0, "client opens empty GCM transform");

            empty[4] ^= 1;
            Throws<AuthenticationTagMismatchException>(() => cipher.Open(empty));
            Throws<AuthenticationTagMismatchException>(() => cipher.OpenClient(empty, sessionId));

            Check(cipher.OpenClient(transform, sessionId).AsSpan().SequenceEqual(message), "client open");
            Check(cipher.Open(transform).Span.SequenceEqual(message), "server open");
            Check(transform.AsSpan(SmbTransformCipher.TransformHeaderSize).SequenceEqual(message), "in-place plaintext");
            var bulk = new byte[65537];
            Array.Fill(bulk, (byte)0x42);
            Check(cipher.Open(cipher.Seal(bulk, sessionId)).Span.SequenceEqual(bulk), "bulk message");

            transform = Hex(expected);
            Throws<InvalidDataException>(() => cipher.Open(transform.AsMemory(0, 51)));
            Throws<InvalidDataException>(() => cipher.OpenClient(transform, sessionId + 1));
            Throws<InvalidDataException>(() => cipher.Open(transform.AsMemory(0, transform.Length - 1)));
            transform[0] ^= 1;
            Throws<InvalidDataException>(() => cipher.Open(transform));
            transform[0] ^= 1;
            transform[42] ^= 1;
            Throws<InvalidDataException>(() => cipher.OpenClient(transform, sessionId));
            transform[42] ^= 1;

            // Changing the CCM nonce padding changes AAD without changing the nonce.
            transform[35] ^= 1;
            Throws<CryptographicException>(() => cipher.OpenClient(transform, sessionId));
            transform[35] ^= 1;
            transform[4] ^= 1;
            Throws<CryptographicException>(() => cipher.Open(transform));
            Check(!transform.AsSpan(SmbTransformCipher.TransformHeaderSize).SequenceEqual(message), "no unauthenticated plaintext");
        }

        Throws<ArgumentException>(() => new SmbTransformCipher(new byte[24]));
    }

    [Fact]
    public static void TestCcm()
    {
        const string reference = "ad06fd2fa49c810690fc2483d5cbc5c5ff8cd658618ce4dc82539f44c825e4dc";
        var key = "0123456789abcdef"u8.ToArray();
        var nonce = FixtureBytes(13);
        var message = FixtureBytes(37);
        var aad = FixtureBytes(65280);
        var buffer = new byte[message.Length + 16];
        int[] associatedDataSizes = [0, 19, 32639, 32640, 65279, 65280];

        foreach (var useFallback in new[] { false, true })
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            for (var nonceSize = 7; nonceSize <= 13; nonceSize++)
            {
                for (var tagSize = 4; tagSize <= 16; tagSize += 2)
                {
                    using var mode = useFallback ? CreateFallbackCcm(key, nonceSize, tagSize) : new Ccm(key, nonceSize, tagSize);
                    var payload = buffer.AsSpan(0, message.Length);
                    var tag = buffer.AsSpan(message.Length, tagSize);
                    foreach (var size in associatedDataSizes)
                    {
                        message.CopyTo(payload);
                        mode.Encrypt(nonce.AsSpan(0, nonceSize), payload, payload, tag, aad.AsSpan(0, size));
                        hash.AppendData(buffer.AsSpan(0, message.Length + tagSize));
                        mode.Decrypt(nonce.AsSpan(0, nonceSize), payload, tag, payload, aad.AsSpan(0, size));
                        Check(payload.SequenceEqual(message), "CCM configurable in-place roundtrip");
                    }
                }
            }
            Equal(reference, hash.GetHashAndReset(), useFallback ? "Go CCM fallback sizes" : "Go CCM preferred-provider sizes");

            using var emptyMode = useFallback ? CreateFallbackCcm(key, 13, 4) : new Ccm(key, 13, 4);
            emptyMode.Encrypt(nonce, [], [], buffer.AsSpan(0, 4), aad.AsSpan(0, 19));
            Equal("8bdc3502", buffer.AsSpan(0, 4), "Go empty configurable CCM tag");
            var error = Throws<CryptographicException>(() => emptyMode.Decrypt(nonce, [], buffer.AsSpan(0, 4), [], aad.AsSpan(0, 19)));
            Check(error.Message == "cipher: incorrect ciphertext length given to CCM", "Go client rejects empty CCM payload");
            Throws<AuthenticationTagMismatchException>(() => emptyMode.Decrypt(nonce, [], buffer.AsSpan(0, 4), [], aad.AsSpan(0, 18)));
        }

        using var boundary = new Ccm(key, 13, 4);
        Check(boundary.MaximumPayloadLength == 65535, "CCM two-byte length limit");
        Throws<ArgumentException>(() => new Ccm(key, 6, 16));
        Throws<ArgumentException>(() => new Ccm(key, 14, 16));
        Throws<ArgumentException>(() => new Ccm(key, 11, 3));
        Throws<ArgumentException>(() => new Ccm(key, 11, 17));
        Throws<ArgumentException>(() => new Ccm(key, 11, 9));
        Throws<ArgumentException>(() => boundary.Encrypt(nonce.AsSpan(0, 12), [], [], buffer.AsSpan(0, 4)));
        Throws<ArgumentException>(() => boundary.Encrypt(nonce, [], [], buffer.AsSpan(0, 6)));

        var max = FixtureBytes(65536);
        var sealedBuffer = new byte[65535 + 4];
        boundary.Encrypt(nonce, max.AsSpan(0, 65535), sealedBuffer.AsSpan(0, 65535), sealedBuffer.AsSpan(65535));
        Equal("a923b7e3c281edff4025f68e6a21b839d4090c615bf2404bc18960a617c4424f",
            SHA256.HashData(sealedBuffer), "Go maximum CCM payload");
        Throws<ArgumentException>(() => boundary.Encrypt(nonce, max, max, buffer.AsSpan(0, 4)));

        using var fallback = CreateFallbackCcm(key, 13, 4);
        fallback.Encrypt(nonce, message, buffer.AsSpan(0, message.Length), buffer.AsSpan(message.Length, 4));
        buffer[message.Length] ^= 0x80;
        Throws<AuthenticationTagMismatchException>(() => fallback.Decrypt(nonce, buffer.AsSpan(0, message.Length),
            buffer.AsSpan(message.Length, 4), buffer.AsSpan(0, message.Length)));
        Check(buffer.AsSpan(0, message.Length).IndexOfAnyExcept((byte)0) < 0, "CCM fallback clears unauthenticated plaintext");
    }

    [Fact]
    public static void TestCmacSubkeys()
    {
        var key = Hex("2b7e151628aed2a6abf7158809cf4f3c");
        var zeroBlock = new byte[AesCmac.TagSize];
        Span<byte> tag = stackalloc byte[AesCmac.TagSize];
        Span<byte> subkey = stackalloc byte[AesCmac.TagSize];
        using var aes = Aes.Create();
        aes.Key = key;

        // Invert the final AES block to recover the RFC 4493 subkey used by CMAC.
        AesCmac.HashData(key, zeroBlock, tag);
        aes.DecryptEcb(tag, subkey, PaddingMode.None);
        Equal("fbeed618357133667c85e08f7236a8de", subkey, "RFC 4493 CMAC K1");

        AesCmac.HashData(key, [], tag);
        aes.DecryptEcb(tag, subkey, PaddingMode.None);
        subkey[0] ^= 0x80; // Remove the first bit of the padded empty block.
        Equal("f7ddac306ae266ccf90bc11ee46d513b", subkey, "RFC 4493 CMAC K2");
    }

    [Fact]
    public static void TestCcmRfc3610Vector1()
    {
        var key = Hex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
        var nonce = Hex("00000003020100a0a1a2a3a4a5");
        var aad = Hex("0001020304050607");
        var plaintext = Hex("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e");
        const string ciphertext = "588c979a61c663d2f066d0c2c0f989806d5f6b61dac384";
        const string expectedTag = "17e8d12cfdf926e0";
        const int tagSize = 8;
        Span<byte> tag = stackalloc byte[tagSize];

        foreach (var useFallback in new[] { false, true })
        {
            using var mode = useFallback ? CreateFallbackCcm(key, nonce.Length, tagSize) : new Ccm(key, nonce.Length, tagSize);
            var test = useFallback ? "RFC 3610 CCM fallback" : "RFC 3610 CCM preferred provider";
            Span<byte> buffer = plaintext.ToArray();
            mode.Encrypt(nonce, buffer, buffer, tag, aad);
            Equal(ciphertext, buffer, $"{test} ciphertext");
            Equal(expectedTag, tag, $"{test} tag");
            mode.Decrypt(nonce, buffer, Hex(expectedTag), buffer, aad);
            Check(buffer.SequenceEqual(plaintext), $"{test} in-place decryption");
        }
    }

    private static Ccm CreateFallbackCcm(ReadOnlySpan<byte> key, int nonceSize, int tagSize)
    {
        using var aes = Aes.Create();
        aes.SetKey(key);
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        return new Ccm(aes.CreateEncryptor(), nonceSize, tagSize);
    }

    private static byte[] FixtureBytes(int count)
    {
        var bytes = new byte[count];
        for (var i = 0; i < bytes.Length; i++)
            bytes[i] = (byte)(i * 37 + 11);
        return bytes;
    }

    private static byte[] Hex(string text) => Convert.FromHexString(text);

    private static void Equal(string expected, ReadOnlySpan<byte> actual, string test) =>
        Check(actual.SequenceEqual(Hex(expected)), $"{test} expected {expected}, got {Convert.ToHexStringLower(actual)}");

    private static void Check(bool condition, string test)
    {
        if (!condition)
            throw new InvalidOperationException(test);
    }

    private static T Throws<T>(Action operation) where T : Exception
    {
        try
        {
            operation();
        }
        catch (T error)
        {
            return error;
        }

        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }
}
