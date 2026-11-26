using System.Globalization;
using System.Security.Cryptography;
using Smb.Kerberos;

internal static partial class PinnedCryptoTests
{
    internal static void Run()
    {
        ProfileSizes();
        ProfileHashes();
        AesSha1StringToKey();
        AesSha2StringToKey();
        Des3StringToKey();
        ProfileSaltBytes();
        Des3DeriveRandomAndKey();
        Des3WeakKeys();
        Rfc3961StandaloneIntegrity();
        NFold();
        Rc4StringToKey();
        AesSha2Vectors();
        CommonChecksumVectors();
        Rfc8009StandaloneInputs();
        AesCtsNextIvVectors();
        ExternalEncryptionType();
    }

    private static void ProfileSizes()
    {
        (EncryptionType Type, int EncryptionId, int ChecksumId, int Key, int ReportedKey, int SeedBits,
            int Confounder, int IntegrityBits, int CipherBits, int MessageBlock, HashAlgorithmName Hash, string Parameters)[] tests =
        [
            (EncryptionType.Des3CbcSha1, 16, 12, 24, 24, 168, 8, 160, 64, 8, HashAlgorithmName.SHA1, ""),
            (EncryptionType.Aes128CtsHmacSha1, 17, 15, 16, 16, 128, 16, 96, 128, 1, HashAlgorithmName.SHA1, "00001000"),
            (EncryptionType.Aes256CtsHmacSha1, 18, 16, 32, 32, 256, 16, 96, 128, 1, HashAlgorithmName.SHA1, "00001000"),
            (EncryptionType.Aes128CtsHmacSha256, 19, 19, 16, 16, 128, 16, 128, 128, 1, HashAlgorithmName.SHA256, "00008000"),
            (EncryptionType.Aes256CtsHmacSha384, 20, 20, 32, 24, 192, 16, 192, 128, 1, HashAlgorithmName.SHA384, "00008000"),
            (EncryptionType.Rc4Hmac, 23, -138, 16, 16, 128, 8, 128, 8, 1, HashAlgorithmName.MD5, "")
        ];
        foreach (var test in tests)
        {
            EncryptionProfile profile = KerberosCryptography.GetProfile(test.Type);
            string name = profile.Name;
            Equal(name, "encryption ID", test.EncryptionId, (int)profile.Type);
            Equal(name, "signed checksum ID", test.ChecksumId, profile.ChecksumType);
            Equal(name, "checksum profile", profile, KerberosCryptography.GetChecksumProfile(test.ChecksumId));
            Equal(name, "encryption key bytes", test.Key, profile.KeySize);
            Equal(name, "reported key bytes", test.ReportedKey, profile.ReportedKeySize);
            Equal(name, "seed bits", test.SeedBits, profile.KeySeedBits);
            Equal(name, "confounder bytes", test.Confounder, profile.ConfounderSize);
            Equal(name, "integrity bits", test.IntegrityBits, profile.IntegrityBits);
            Equal(name, "checksum bytes", test.IntegrityBits / 8, profile.ChecksumSize);
            Equal(name, "cipher block bits", test.CipherBits, profile.CipherBlockBits);
            Equal(name, "message block bytes", test.MessageBlock, profile.MessageBlockSize);
            Equal(name, "hash", test.Hash, profile.Hash);
            Equal(name, "default string-to-key parameters", test.Parameters, profile.DefaultParameters);
            EncryptionKey key = KerberosCryptography.GenerateKey(profile);
            try { Equal(name, "generated protocol key size", test.Key, key.Value.Length); }
            finally { CryptographicOperations.ZeroMemory(key.Value); }
        }
        Equal("iteration parameters", "parse high bit", 0x80000000u,
            KerberosCryptography.ParseIterationParameters("80000000"));
        Equal("iteration parameters", "encode all bits", "ffffffff",
            KerberosCryptography.FormatIterationParameters(uint.MaxValue));
    }

    private static void ProfileHashes()
    {
        byte[] input = Enumerable.Range(0, 257).Select(static value => (byte)value).ToArray();
        byte[] alternate = [0xff, 0x00, 0x80, 0x42, 0x0a];
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "profile-hashes.txt")))
        {
            string[] fields = line.Split(' ');
            EncryptionProfile profile = KerberosCryptography.GetProfile((EncryptionType)int.Parse(fields[0], CultureInfo.InvariantCulture));
            IEncryptionType contract = profile;
            Func<HashAlgorithm> factory = contract.GetHashFunc();
            using HashAlgorithm first = factory();
            using HashAlgorithm second = factory();
            Equal(profile.Name, "independent hash instances", false, ReferenceEquals(first, second));

            first.TransformBlock(input, 0, 63, null, 0);
            second.TransformBlock(alternate, 0, 2, null, 0);
            first.TransformBlock(input, 63, 65, null, 0);
            second.TransformFinalBlock(alternate, 2, alternate.Length - 2);
            first.TransformFinalBlock(input, 128, input.Length - 128);
            Bytes(profile.Name, "first streaming digest", fields[1], first.Hash);
            Bytes(profile.Name, "second streaming digest", fields[2], second.Hash);

            first.TransformBlock(input, 0, 63, null, 0);
            first.Initialize();
            first.TransformFinalBlock([], 0, 0);
            Bytes(profile.Name, "empty digest after reset", fields[3], first.Hash);
            Bytes(profile.Name, "first digest after reuse", fields[1], first.ComputeHash(input));

            using HashAlgorithm fresh = profile.GetHashFunc()();
            Bytes(profile.Name, "fresh empty digest", fields[3], fresh.ComputeHash([]));
        }
    }

    private static void Rc4StringToKey()
    {
        const string name = "RFC 4757 string-to-key (foo)";
        EncryptionKey key = KerberosCryptography.StringToKey(EncryptionType.Rc4Hmac, "foo", string.Empty);
        Equal(name, "key type", EncryptionType.Rc4Hmac, key.Type);
        Bytes(name, "key", "ac8e657f83df82beea5d43bdaf7800cc", key.Value);
    }

    private static void Equal<T>(string test, string field, T expected, T actual) where T : notnull
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"{test} {field}: expected {expected}, received {actual}.");
    }

    private static void Bytes(string test, string field, string expected, ReadOnlySpan<byte> actual)
        => Bytes(test, field, Convert.FromHexString(expected), actual);

    private static void Bytes(string test, string field, ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual)
    {
        if (!actual.SequenceEqual(expected))
            throw new InvalidOperationException(
                $"{test} {field}: expected {Convert.ToHexString(expected)}, received {Convert.ToHexString(actual)}.");
    }
}
