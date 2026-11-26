using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Smb.Kerberos;

internal static partial class PinnedCryptoTests
{
    private static void AesCtsNextIvVectors()
    {
        IEncryptionType profile = KerberosCryptography.GetProfile(EncryptionType.Aes128CtsHmacSha1);
        ReadOnlySpan<byte> key = "chicken teriyaki"u8;
        ReadOnlySpan<byte> input = "I would like the General Gau's Chicken, please, and wonton soup."u8;
        (int Size, string Ciphertext, string NextIv)[] vectors =
        [
            (17, "c6353568f2bf8cb4d8a580362da7ff7f97", "c6353568f2bf8cb4d8a580362da7ff7f"),
            (31, "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5", "fc00783e0efdb2c1d445d4c8eff7ed22"),
            (32, "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584", "39312523a78662d5be7fcbcc98ebf5a8"),
            (47, "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e39312523a78662d5be7fcbcc98ebf5", "b3fffd940c16a18c1b5549d2f838029e"),
            (48, "97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd839312523a78662d5be7fcbcc98ebf5a8", "9dad8bbb96c4cdc03bc103e1a194bbd8"),
            (64, "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a84807efe836ee89a526730dbc2f7bc8409dad8bbb96c4cdc03bc103e1a194bbd8", "4807efe836ee89a526730dbc2f7bc840")
        ];
        foreach (var vector in vectors)
        {
            string name = $"RFC 3962 appendix B ({vector.Size} bytes)";
            var (nextIv, ciphertext) = profile.EncryptData(key, input[..vector.Size]);
            Bytes(name, "ciphertext", vector.Ciphertext, ciphertext);
            Bytes(name, "next IV", vector.NextIv, nextIv);
            nextIv[0] ^= 1;
            Bytes(name, "plain data", input[..vector.Size], profile.DecryptData(key, ciphertext));
        }
    }

    private static void ExternalEncryptionType()
    {
        const string name = "caller-defined encryption type";
        const uint usage = 42;
        IEncryptionType profile = new AesGcmTestProfile();
        ReadOnlySpan<byte> message = "extension test"u8;
        Equal(name, "default reported key size", profile.KeySize, profile.ReportedKeySize);
        using HashAlgorithm hash = profile.GetHashFunc()();
        Bytes(name, "default hash factory", SHA256.HashData(message), hash.ComputeHash(message.ToArray()));
        EncryptionKey key = KerberosCryptography.GenerateKey(profile);
        Equal(name, "key type", profile.Type, key.Type);
        Equal(name, "key size", profile.KeySize, key.Value.Length);

        Bytes(name, "string-to-key", SHA256.HashData("passwordsaltcustom"u8),
            KerberosCryptography.StringToKey(profile, "password", "salt", "custom").Value);
        Bytes(name, "default parameters", SHA256.HashData("passwordsaltdefault"u8),
            KerberosCryptography.StringToKey(profile, "password", "salt").Value);
        Bytes(name, "PBKDF2", Rfc2898DeriveBytes.Pbkdf2("password"u8, "salt"u8, 2, HashAlgorithmName.SHA256, 32),
            KerberosCryptography.DerivePbkdf2(profile, "password", "salt"u8, 2));
        Bytes(name, "keyed hash", HMACSHA256.HashData(HMACSHA256.HashData(key.Value, "label"u8), message)[..16],
            KerberosCryptography.GetKeyedHash(profile, key.Value, message, "label"u8));
        Bytes(name, "SHA-2 KDF", HMACSHA256.HashData(key.Value, "\0\0\0\u0001label\0context\0\0\0\u0040"u8)[..8],
            KerberosCryptography.Sha2Kdf(profile, key.Value, "label"u8, "context"u8, 8));
        byte[] expectedPrf = profile.EncryptData(HMACSHA256.HashData(key.Value, "prf"u8), SHA256.HashData(message)[..16]).Ciphertext;
        Bytes(name, "PRF", expectedPrf, KerberosCryptography.PseudoRandom(profile, key.Value, message));

        var (nextIv, data) = KerberosCryptography.EncryptWithNextIv(profile, message, key, usage, keyVersion: 4);
        Equal(name, "IV length", 0, nextIv.Length);
        Equal(name, "envelope type", profile.Type, data.Type);
        Equal(name, "key version", 4u, data.KeyVersion);
        Bytes(name, "authenticated plaintext", message, KerberosCryptography.Decrypt(profile, data, key, usage));
        Equal(name, "verify integrity", true, profile.VerifyIntegrity(key.Value, data.Cipher, message, usage));
        Equal(name, "wrong usage", false, profile.VerifyIntegrity(key.Value, data.Cipher, message, usage + 1));
        KerberosChecksum checksum = KerberosCryptography.Checksum(profile, message, key, usage);
        Equal(name, "checksum type", profile.ChecksumType, checksum.Type);
        Equal(name, "verify checksum", true, KerberosCryptography.VerifyChecksum(profile, message, key, usage, checksum));
        Equal(name, "wrong checksum type", false, KerberosCryptography.VerifyChecksum(profile, message, key, usage, checksum with { Type = 19 }));
        Equal(name, "wrong checksum usage", false, KerberosCryptography.VerifyChecksum(profile, message, key, usage + 1, checksum));
        Throws(KerberosErrorCode.BadIntegrity, () => KerberosCryptography.Decrypt(profile,
            data with { Type = EncryptionType.Aes256CtsHmacSha384 }, key, usage));
        Throws(KerberosErrorCode.BadIntegrity, () => KerberosCryptography.Decrypt(profile,
            data, key with { Type = EncryptionType.Aes256CtsHmacSha384 }, usage));
        Throws(KerberosErrorCode.EncryptionTypeUnsupported, () => KerberosCryptography.GetProfile(profile.Type));
        Throws(KerberosErrorCode.EncryptionTypeUnsupported, () => KerberosCryptography.GetChecksumProfile(profile.ChecksumType));
        Throws(KerberosErrorCode.EncryptionTypeUnsupported, () => KerberosCryptography.Decrypt(data, key, usage));
        data.Cipher[^1] ^= 1;
        Throws(KerberosErrorCode.BadIntegrity, () => KerberosCryptography.Decrypt(profile, data, key, usage));

        static void Throws(KerberosErrorCode expected, Action operation)
        {
            try { operation(); }
            catch (KerberosException exception) when (exception.Code == expected) { return; }
            throw new InvalidOperationException($"Expected Kerberos error {expected}.");
        }
    }

    private static void CommonChecksumVectors()
    {
        IEncryptionType custom = new CommonChecksumTestProfile();
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "profile-checksums.txt")))
        {
            string[] fields = line.Split(' ');
            string name = fields[0];
            if (name == "custom-error")
            {
                Equal(name, "failed derivation rejects even an empty checksum", false,
                    KerberosCryptography.VerifyChecksum(custom, [], [], [], 0));
                continue;
            }

            (IEncryptionType Profile, byte[] Key, byte[] Data, uint Usage) vector = name switch
            {
                "rc4" => (KerberosCryptography.GetProfile(EncryptionType.Rc4Hmac), "synthetic key 01"u8.ToArray(), [0, 0x80, 0xff, 1], 3u),
                "custom" => (custom, "fixture"u8.ToArray(), [0, 0x80, 0xff, 1], 0x81234567u),
                "custom-long-key" => (custom, Enumerable.Repeat((byte)0x5a, 140).ToArray(), [], 0u),
                _ => throw new InvalidOperationException($"Unexpected checksum fixture {name}.")
            };
            var (profile, key, data, usage) = vector;
            byte[] common = Convert.FromHexString(fields[1]);
            byte[] specific = Convert.FromHexString(fields[2]);
            Bytes(name, "common checksum bytes", common, KerberosCryptography.GetChecksumHash(profile, key, data, usage));
            Bytes(name, "profile checksum bytes", specific, profile.GetChecksumHash(key, data, usage));
            Equal(name, "common checksum", bool.Parse(fields[3]),
                KerberosCryptography.VerifyChecksum(profile, key, data, common, usage));
            Equal(name, "profile checksum via common verifier", bool.Parse(fields[4]),
                KerberosCryptography.VerifyChecksum(profile, key, data, specific, usage));
            Equal(name, "common checksum via profile verifier", bool.Parse(fields[5]),
                profile.VerifyChecksum(key, data, common, usage));
            Equal(name, "profile checksum", bool.Parse(fields[6]), profile.VerifyChecksum(key, data, specific, usage));
            byte[] wrapped = [0xaa, .. data, 0xbb];
            Equal(name, "sliced message", true,
                KerberosCryptography.VerifyChecksum(profile, key, wrapped.AsSpan(1, data.Length), common, usage));
            Equal(name, "different message", false,
                KerberosCryptography.VerifyChecksum(profile, key, [.. data, 0], common, usage));
            Equal(name, "different checksum", false,
                KerberosCryptography.VerifyChecksum(profile, key, data, common.AsSpan(1), usage));
        }

        IEncryptionType aes = KerberosCryptography.GetProfile(EncryptionType.Aes128CtsHmacSha1);
        Equal("common checksum", "invalid AES-SHA1 key", false,
            KerberosCryptography.VerifyChecksum(aes, "short"u8, "data"u8, [], 0));
    }

    private class AesGcmTestProfile : IEncryptionType
    {
        public EncryptionType Type => (EncryptionType)(-1111);
        public int ChecksumType => -1112;
        public int KeySize => 32;
        public int KeySeedBits => 128;
        public string DefaultParameters => "default";
        public int IntegrityBits => 128;
        public int MessageBlockSize => 16;
        public int CipherBlockBits => 128;
        public int ConfounderSize => 0;
        public HashAlgorithmName Hash => HashAlgorithmName.SHA256;

        public byte[] StringToKey(string password, string salt, string? parameters = null)
            => SHA256.HashData(Encoding.UTF8.GetBytes(password + salt + (parameters ?? DefaultParameters)));

        public byte[] RandomToKey(ReadOnlySpan<byte> seed)
        {
            if (seed.Length != KeySeedBits / 8)
                throw new ArgumentException("Incorrect seed length.", nameof(seed));
            return SHA256.HashData(seed);
        }

        public byte[] DeriveKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label) => HMACSHA256.HashData(key, label);
        public byte[] DeriveRandom(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label) => DeriveKey(key, label)[..16];

        public (byte[] NextIv, byte[] Ciphertext) EncryptData(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
        {
            using Aes aes = Aes.Create();
            aes.SetKey(key);
            return ([], aes.EncryptEcb(data, PaddingMode.PKCS7));
        }

        public byte[] DecryptData(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
        {
            using Aes aes = Aes.Create();
            aes.SetKey(key);
            return aes.DecryptEcb(data, PaddingMode.PKCS7);
        }

        public (byte[] NextIv, byte[] Ciphertext) EncryptMessage(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, uint usage)
        {
            using var aes = new AesGcm(key, 16);
            var output = new byte[12 + message.Length + 16];
            RandomNumberGenerator.Fill(output.AsSpan(0, 12));
            aes.Encrypt(output.AsSpan(0, 12), message, output.AsSpan(12, message.Length), output.AsSpan(^16), Usage(usage));
            return ([], output);
        }

        public byte[] DecryptMessage(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, uint usage)
        {
            if (ciphertext.Length < 28)
                throw new KerberosException(KerberosErrorCode.BadIntegrity, "Truncated message.");
            using var aes = new AesGcm(key, 16);
            byte[] plaintext = new byte[ciphertext.Length - 28];
            try { aes.Decrypt(ciphertext[..12], ciphertext[12..^16], ciphertext[^16..], plaintext, Usage(usage)); }
            catch (CryptographicException exception)
            {
                throw new KerberosException(KerberosErrorCode.BadIntegrity, "Invalid authentication tag.", exception);
            }
            return plaintext;
        }

        public bool VerifyIntegrity(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> plaintext, uint usage)
        {
            try
            {
                byte[] verified = DecryptMessage(key, ciphertext, usage);
                try { return CryptographicOperations.FixedTimeEquals(verified, plaintext); }
                finally { CryptographicOperations.ZeroMemory(verified); }
            }
            catch (KerberosException exception) when (exception.Code == KerberosErrorCode.BadIntegrity) { return false; }
        }

        public byte[] GetChecksumHash(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, uint usage)
            => HMACSHA256.HashData(key, [.. Usage(usage), .. data])[..16];

        public bool VerifyChecksum(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> checksum, uint usage)
            => CryptographicOperations.FixedTimeEquals(checksum, GetChecksumHash(key, data, usage));

        protected static byte[] Usage(uint usage)
        {
            byte[] value = new byte[sizeof(uint)];
            BinaryPrimitives.WriteUInt32BigEndian(value, usage);
            return value;
        }
    }

    private sealed class CommonChecksumTestProfile : AesGcmTestProfile, IEncryptionType
    {
        public new int IntegrityBits => 136;
        public Func<HashAlgorithm> GetHashFunc() => SHA512.Create;

        public new byte[] DeriveKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label)
            => key.IsEmpty ? throw new CryptographicException("Empty fixture key.") : [.. key, .. label];

        public new byte[] GetChecksumHash(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, uint usage)
            => HMACSHA256.HashData(key, [.. Usage(usage), 0x99, .. data])[..17];

        public new bool VerifyChecksum(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> checksum, uint usage)
            => CryptographicOperations.FixedTimeEquals(checksum, GetChecksumHash(key, data, usage));
    }
}
