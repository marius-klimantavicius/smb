using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Kerberos;

public sealed record EncryptionProfile(
    EncryptionType Type, string Name, int KeySize, int SeedSize, int ConfounderSize,
    int ChecksumSize, int ChecksumType, HashAlgorithmName Hash, int DefaultIterations)
{
    public int CipherBlockBits => Type switch
    {
        EncryptionType.Des3CbcSha1 => 64,
        EncryptionType.Rc4Hmac => 8,
        _ => 128
    };

    public int MessageBlockSize => Type == EncryptionType.Des3CbcSha1 ? 8 : 1;
    public int ReportedKeySize => Type == EncryptionType.Aes256CtsHmacSha384 ? SeedSize : KeySize;
    public int KeySeedBits => SeedSize * 8;
    public int IntegrityBits => ChecksumSize * 8;
    public string DefaultParameters => DefaultIterations == 0 ? string.Empty : DefaultIterations.ToString("x8");
}

public static class KerberosCryptography
{
    private static readonly EncryptionProfile Des3 = new(EncryptionType.Des3CbcSha1,
        "des3-cbc-sha1-kd", 24, 21, 8, 20, 12, HashAlgorithmName.SHA1, 0);
    private static readonly EncryptionProfile Aes128Sha1 = new(EncryptionType.Aes128CtsHmacSha1,
        "aes128-cts-hmac-sha1-96", 16, 16, 16, 12, 15, HashAlgorithmName.SHA1, 4096);
    private static readonly EncryptionProfile Aes256Sha1 = new(EncryptionType.Aes256CtsHmacSha1,
        "aes256-cts-hmac-sha1-96", 32, 32, 16, 12, 16, HashAlgorithmName.SHA1, 4096);
    private static readonly EncryptionProfile Aes128Sha2 = new(EncryptionType.Aes128CtsHmacSha256,
        "aes128-cts-hmac-sha256-128", 16, 16, 16, 16, 19, HashAlgorithmName.SHA256, 32768);
    private static readonly EncryptionProfile Aes256Sha2 = new(EncryptionType.Aes256CtsHmacSha384,
        "aes256-cts-hmac-sha384-192", 32, 24, 16, 24, 20, HashAlgorithmName.SHA384, 32768);
    private static readonly EncryptionProfile Rc4 = new(EncryptionType.Rc4Hmac,
        "rc4-hmac", 16, 16, 8, 16, -138, HashAlgorithmName.MD5, 0);
    private static readonly byte[] AesIv = new byte[16];
    private static readonly byte[] DesIv = new byte[8];

    public static EncryptionProfile GetProfile(EncryptionType type) => FindProfile(type) ??
        throw new KerberosException(KerberosErrorCode.EncryptionTypeUnsupported, $"Unknown or unsupported encryption type {(int)type}.");

    internal static bool IsSupported(EncryptionType type) => FindProfile(type) is not null;

    private static EncryptionProfile? FindProfile(EncryptionType type) => type switch
    {
        EncryptionType.Des3CbcSha1 => Des3,
        EncryptionType.Aes128CtsHmacSha1 => Aes128Sha1,
        EncryptionType.Aes256CtsHmacSha1 => Aes256Sha1,
        EncryptionType.Aes128CtsHmacSha256 => Aes128Sha2,
        EncryptionType.Aes256CtsHmacSha384 => Aes256Sha2,
        EncryptionType.Rc4Hmac => Rc4,
        _ => null
    };

    public static EncryptionProfile GetChecksumProfile(int type) => type switch
    {
        12 => Des3,
        15 => Aes128Sha1,
        16 => Aes256Sha1,
        19 => Aes128Sha2,
        20 => Aes256Sha2,
        -138 => Rc4,
        _ => throw new KerberosException(KerberosErrorCode.EncryptionTypeUnsupported, $"Unknown or unsupported checksum type {type}.")
    };

    public static EncryptionKey GenerateKey(EncryptionType type)
    {
        EncryptionProfile profile = GetProfile(type);
        int seedSize = profile == Des3 ? profile.SeedSize : profile.KeySize;
        byte[] seed = RandomNumberGenerator.GetBytes(seedSize);
        try
        {
            return new(type, RandomToKey(type, seed));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    public static byte[] RandomToKey(EncryptionType type, ReadOnlySpan<byte> seed)
    {
        EncryptionProfile profile = GetProfile(type);
        if (profile == Rc4)
            return LegacyKerberosCrypto.Md4(seed);
        if (profile != Des3)
            return seed.ToArray();

        if (seed.Length != Des3.SeedSize)
            throw new ArgumentException("A triple DES seed must be 21 bytes.", nameof(seed));
        byte[] key = new byte[Des3.KeySize];
        for (int segment = 0; segment < 3; segment++)
        {
            ReadOnlySpan<byte> source = seed.Slice(segment * 7, 7);
            Span<byte> destination = key.AsSpan(segment * 8, 8);
            byte last = 0;
            for (int index = 0; index < source.Length; index++)
            {
                last |= (byte)((source[index] & 1) << (index + 1));
                destination[index] = OddParity(source[index]);
            }
            destination[7] = OddParity(last);
            byte[] subkey = destination.ToArray();
            if (DES.IsWeakKey(subkey) || DES.IsSemiWeakKey(subkey))
                destination[7] ^= 0xF0;
            CryptographicOperations.ZeroMemory(subkey);
        }
        return key;
    }

    public static EncryptionKey StringToKey(
        EncryptionType type, string password, string salt, uint? iterations = null)
    {
        EncryptionProfile profile = GetProfile(type);
        // Triple DES encodes the joined text for callers of the string API.
        if (profile == Des3)
            return StringToKey(profile, password + salt, [], iterations);
        if (profile == Rc4)
            return StringToKey(profile, password, [], iterations);
        if (IsSha2(profile))
            salt ??= string.Empty;
        return StringToKey(profile, password, Encoding.UTF8.GetBytes(salt), iterations);
    }

    internal static EncryptionKey StringToKey(EncryptionType type, string password, ReadOnlySpan<byte> salt, uint? iterations)
        => StringToKey(GetProfile(type), password, salt, iterations);

    private static EncryptionKey StringToKey(EncryptionProfile profile, string password, ReadOnlySpan<byte> salt, uint? iterations)
    {
        EncryptionType type = profile.Type;
        if (profile == Rc4)
            return new(type, LegacyKerberosCrypto.Rc4StringToKey(password));
        if (profile == Des3)
        {
            if (iterations.HasValue)
                throw new ArgumentException("Triple DES string-to-key parameters must be empty.", nameof(iterations));
            int passwordSize = Encoding.UTF8.GetByteCount(password);
            byte[] combined = new byte[checked(passwordSize + salt.Length)];
            try
            {
                Encoding.UTF8.GetBytes(password, combined);
                salt.CopyTo(combined.AsSpan(passwordSize));
                byte[] seed = RandomToKey(type, NFold(combined, profile.SeedSize));
                try { return new(type, DeriveKey(type, seed, "kerberos"u8)); }
                finally { CryptographicOperations.ZeroMemory(seed); }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(combined);
            }
        }

        if (IsSha2(profile))
            salt = Sha2Salt(profile, salt);

        byte[] initial = DerivePbkdf2(profile, password, salt, iterations ?? (uint)profile.DefaultIterations);
        try { return new(type, DeriveKey(type, initial, "kerberos"u8)); }
        finally { CryptographicOperations.ZeroMemory(initial); }
    }

    public static byte[] DerivePbkdf2(EncryptionType type, string password, string salt, uint iterations)
    {
        EncryptionProfile profile = GetProfile(type);
        if (profile.DefaultIterations == 0)
            throw new KerberosException(KerberosErrorCode.EncryptionTypeUnsupported, "The profile does not derive keys using PBKDF2.");
        return DerivePbkdf2(profile, password, Encoding.UTF8.GetBytes(salt), iterations);
    }

    private static byte[] DerivePbkdf2(EncryptionProfile profile, string password, ReadOnlySpan<byte> salt, uint iterations)
    {
        int iterationCount = checked((int)Math.Max(iterations, 1));
        ArgumentNullException.ThrowIfNull(password);
        return Rfc2898DeriveBytes.Pbkdf2(password.AsSpan(), salt, iterationCount, profile.Hash, profile.KeySize);
    }

    public static uint ParseIterationParameters(string parameters)
    {
        byte[] bytes = Convert.FromHexString(parameters);
        if (bytes.Length != sizeof(uint))
            throw new FormatException("Kerberos string-to-key parameters must contain four bytes.");
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    public static string FormatIterationParameters(uint iterations)
        => iterations.ToString("x8", System.Globalization.CultureInfo.InvariantCulture);

    public static string Sha2Salt(EncryptionProfile profile, string salt) => profile.Name + "\0" + salt;

    internal static byte[] Sha2Salt(EncryptionProfile profile, ReadOnlySpan<byte> salt)
    {
        string prefix = Sha2Salt(profile, string.Empty);
        int prefixSize = Encoding.UTF8.GetByteCount(prefix);
        byte[] prefixedSalt = new byte[checked(prefixSize + salt.Length)];
        Encoding.UTF8.GetBytes(prefix, prefixedSalt);
        salt.CopyTo(prefixedSalt.AsSpan(prefixSize));
        return prefixedSalt;
    }

    public static byte[] ChecksumUsage(uint usage) => Usage(usage, 0x99);

    public static byte[] EncryptionUsage(uint usage) => Usage(usage, 0xAA);

    public static byte[] IntegrityUsage(uint usage) => Usage(usage, 0x55);

    public static byte[] MicrosoftMessageType(uint usage) => Rc4Usage(usage);

    public static byte[] DeriveKey(EncryptionType type, ReadOnlySpan<byte> baseKey, ReadOnlySpan<byte> label)
    {
        EncryptionProfile profile = GetProfile(type);
        if (profile == Rc4)
            return HMACMD5.HashData(baseKey, label);

        if (IsSha2(profile))
        {
            bool longKey = profile == Aes256Sha2 &&
                (label.SequenceEqual("kerberos"u8) || (!label.IsEmpty && label[^1] == 0xAA));
            return Sha2Kdf(profile.Hash, baseKey, label, [], longKey ? 32 : profile.SeedSize);
        }

        byte[] random = DeriveRandom(type, baseKey, label);
        try { return RandomToKey(type, random); }
        finally { CryptographicOperations.ZeroMemory(random); }
    }

    public static byte[] DeriveRandom(EncryptionType type, ReadOnlySpan<byte> baseKey, ReadOnlySpan<byte> label)
    {
        EncryptionProfile profile = GetProfile(type);
        if (IsSha2(profile))
            return Sha2Kdf(profile.Hash, baseKey, "prf"u8, label, profile == Aes256Sha2 ? 6 : 4);

        ValidateKey(profile, baseKey);
        byte[] current = NFold(label, profile.CipherBlockBits / 8);
        byte[] output = new byte[profile.SeedSize];
        if (profile == Rc4)
        {
            for (int offset = 0; offset < output.Length; offset++)
            {
                byte[] next = LegacyKerberosCrypto.Rc4(baseKey, current);
                CryptographicOperations.ZeroMemory(current);
                current = next;
                output[offset] = current[0];
            }
            CryptographicOperations.ZeroMemory(current);
            return output;
        }
        if (profile == Des3 && DesCompatibility.IsRepeated(baseKey))
        {
            for (int offset = 0; offset < output.Length; offset += current.Length)
            {
                byte[] next = DesCompatibility.TransformRepeated(baseKey, current, true);
                CryptographicOperations.ZeroMemory(current);
                current = next;
                current.AsSpan(0, Math.Min(current.Length, output.Length - offset)).CopyTo(output.AsSpan(offset));
            }
            CryptographicOperations.ZeroMemory(current);
            return output;
        }

        using SymmetricAlgorithm cipher = profile == Des3 ? TripleDES.Create() : Aes.Create();
        cipher.SetKey(baseKey);
        for (int offset = 0; offset < output.Length; offset += current.Length)
        {
            cipher.EncryptEcb(current, current, PaddingMode.None);
            current.AsSpan(0, Math.Min(current.Length, output.Length - offset)).CopyTo(output.AsSpan(offset));
        }

        CryptographicOperations.ZeroMemory(current);
        return output;
    }

    public static byte[] PseudoRandom(EncryptionType type, ReadOnlySpan<byte> key, ReadOnlySpan<byte> input)
    {
        EncryptionProfile profile = GetProfile(type);
        byte[] hash = profile.Hash == HashAlgorithmName.MD5 ? MD5.HashData(input)
            : profile.Hash == HashAlgorithmName.SHA256 ? SHA256.HashData(input)
            : profile.Hash == HashAlgorithmName.SHA384 ? SHA384.HashData(input)
            : SHA1.HashData(input);
        byte[] randomKey = DeriveKey(type, key, "prf"u8);
        try { return EncryptData(type, randomKey, hash.AsSpan(0, profile.MessageBlockSize)).Ciphertext; }
        finally { CryptographicOperations.ZeroMemory(randomKey); }
    }

    public static (byte[] NextIv, byte[] Ciphertext) EncryptData(EncryptionType type, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> data)
    {
        EncryptionProfile profile = GetProfile(type);
        ValidateKey(profile, key);
        if (profile == Rc4)
            return ([], LegacyKerberosCrypto.Rc4(key, data));
        if (profile == Des3)
        {
            byte[] padded = ZeroPad(data, 8);
            var encrypted = TransformDes(key, padded, true);
            CryptographicOperations.ZeroMemory(padded);
            return (encrypted[^8..], encrypted);
        }
        if (data.IsEmpty)
            return ([], []);

        byte[] ciphertext = EncryptAesCts(key, data);
        int start = data.Length <= 16 ? 0 : ((data.Length - 1) / 16 - 1) * 16;
        return (ciphertext.AsSpan(start, 16).ToArray(), ciphertext);
    }

    public static byte[] DecryptData(EncryptionType type, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        EncryptionProfile profile = GetProfile(type);
        ValidateKey(profile, key);
        if (profile == Rc4)
            return LegacyKerberosCrypto.Rc4(key, data);
        if (data.Length < profile.CipherBlockBits / 8)
            throw new KerberosException(KerberosErrorCode.BadIntegrity, "Ciphertext is shorter than one block.");
        return profile == Des3 ? TransformDes(key, data, false) : DecryptAesCts(key, data);
    }

    public static byte[] ZeroPad(ReadOnlySpan<byte> data, int blockSize)
    {
        ValidatePaddingInput(data, blockSize);
        int padding = (blockSize - data.Length % blockSize) % blockSize;
        byte[] padded = new byte[checked(data.Length + padding)];
        data.CopyTo(padded);
        return padded;
    }

    public static byte[] Pkcs7Pad(ReadOnlySpan<byte> data, int blockSize)
    {
        ValidatePaddingInput(data, blockSize);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(blockSize, byte.MaxValue);
        int padding = blockSize - data.Length % blockSize;
        byte[] padded = new byte[checked(data.Length + padding)];
        data.CopyTo(padded);
        padded.AsSpan(data.Length).Fill((byte)padding);
        return padded;
    }

    public static byte[] Pkcs7Unpad(ReadOnlySpan<byte> data, int blockSize)
    {
        ValidatePaddingInput(data, blockSize);
        int padding = data[^1];
        if (data.Length % blockSize != 0 || padding == 0 || padding > data.Length ||
            data[^padding..].ContainsAnyExcept((byte)padding))
            throw new FormatException("Invalid PKCS#7 padding.");
        return data[..^padding].ToArray();
    }

    private static void ValidatePaddingInput(ReadOnlySpan<byte> data, int blockSize)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(blockSize);
        if (data.IsEmpty)
            throw new ArgumentException("Data cannot be empty.", nameof(data));
    }

    public static byte[] NFold(ReadOnlySpan<byte> input, int outputLength)
    {
        if (input.IsEmpty)
            throw new ArgumentException("The input cannot be empty.", nameof(input));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(outputLength);
        int gcd = input.Length;
        int divisor = outputLength;
        while (divisor != 0)
            (gcd, divisor) = (divisor, gcd % divisor);
        int repetitions = outputLength / gcd;
        byte[] output = new byte[outputLength];
        byte[] repeated = new byte[checked(repetitions * input.Length)];
        int inputBits = checked(input.Length * 8);
        for (int repetition = 0; repetition < repetitions; repetition++)
        {
            Span<byte> part = repeated.AsSpan(repetition * input.Length, input.Length);
            for (int bit = 0; bit < inputBits; bit++)
            {
                int rotated = (bit + 13 * repetition) % inputBits;
                int value = (input[bit / 8] >> (7 - bit % 8)) & 1;
                part[rotated / 8] |= (byte)(value << (7 - rotated % 8));
            }
        }

        for (int offset = 0; offset < repeated.Length; offset += outputLength)
        {
            int carry = 0;
            for (int index = outputLength - 1; index >= 0; index--)
            {
                int sum = output[index] + repeated[offset + index] + carry;
                output[index] = (byte)sum;
                carry = sum >> 8;
            }
            for (int index = outputLength - 1; carry != 0 && index >= 0; index--)
            {
                int sum = output[index] + carry;
                output[index] = (byte)sum;
                carry = sum >> 8;
            }
        }
        return output;
    }

    public static KerberosChecksum Checksum(ReadOnlySpan<byte> message, EncryptionKey key, uint usage)
        => new(GetProfile(key.Type).ChecksumType, ChecksumBytes(message, key, usage, 0x99));

    public static bool VerifyChecksum(
        ReadOnlySpan<byte> message, EncryptionKey key, uint usage, KerberosChecksum checksum)
    {
        EncryptionProfile profile = GetChecksumProfile(checksum.Type);
        return CryptographicOperations.FixedTimeEquals(checksum.Value,
            ChecksumBytes(message, new(profile.Type, key.Value), usage, 0x99));
    }

    public static EncryptedData Encrypt(ReadOnlySpan<byte> message, EncryptionKey key, uint usage, uint keyVersion = 0)
    {
        EncryptionProfile profile = GetProfile(key.Type);
        byte[] confounder = RandomNumberGenerator.GetBytes(profile.ConfounderSize);
        try
        {
            return new(key.Type, keyVersion, EncryptMessage(profile, message, key.Value, usage, confounder));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(confounder);
        }
    }

    public static byte[] Decrypt(EncryptedData data, EncryptionKey key, uint usage)
        => Decrypt(data.Cipher, key, usage);

    public static byte[] Decrypt(ReadOnlySpan<byte> ciphertext, EncryptionKey key, uint usage)
    {
        EncryptionProfile profile = GetProfile(key.Type);
        if (ciphertext.Length < profile.ConfounderSize + profile.ChecksumSize)
            throw new KerberosException(KerberosErrorCode.BadIntegrity, "Encrypted message is too short.");

        ValidateKey(profile, key.Value);
        ReadOnlySpan<byte> checksum = profile == Rc4
            ? ciphertext[..profile.ChecksumSize] : ciphertext[^profile.ChecksumSize..];
        ReadOnlySpan<byte> encrypted = profile == Rc4
            ? ciphertext[profile.ChecksumSize..] : ciphertext[..^profile.ChecksumSize];
        byte[] plain;
        byte[] expected;
        if (profile == Rc4)
        {
            byte[] signingKey = HMACMD5.HashData(key.Value, Rc4Usage(usage));
            byte[] encryptionKey = HMACMD5.HashData(signingKey, checksum);
            plain = LegacyKerberosCrypto.Rc4(encryptionKey, encrypted);
            expected = HMACMD5.HashData(signingKey, plain);
            CryptographicOperations.ZeroMemory(signingKey);
            CryptographicOperations.ZeroMemory(encryptionKey);
        }
        else
        {
            if (IsSha2(profile))
            {
                byte[] input = new byte[AesIv.Length + encrypted.Length];
                encrypted.CopyTo(input.AsSpan(AesIv.Length));
                expected = ChecksumBytes(input, key, usage, 0x55);
                VerifyIntegrity(checksum, expected);
            }

            byte[] encryptionKey = DeriveKey(key.Type, key.Value, Usage(usage, 0xAA));
            try
            {
                plain = profile == Des3
                    ? TransformDes(encryptionKey, encrypted, false)
                    : DecryptAesCts(encryptionKey, encrypted);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encryptionKey);
            }
            expected = IsSha2(profile) ? checksum.ToArray() : ChecksumBytes(plain, key, usage, 0x55);
        }

        try
        {
            VerifyIntegrity(checksum, expected);
            return plain.AsSpan(profile.ConfounderSize).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    internal static byte[] EncryptMessage(EncryptionProfile profile, ReadOnlySpan<byte> message,
        byte[] key, uint usage, ReadOnlySpan<byte> confounder)
    {
        ValidateKey(profile, key);
        if (confounder.Length != profile.ConfounderSize)
            throw new ArgumentException("The confounder must match the profile's confounder size.", nameof(confounder));
        int length = checked(confounder.Length + message.Length);
        if (profile == Des3)
            length = checked((length + 7) / 8 * 8);
        byte[] plain = new byte[length];
        confounder.CopyTo(plain);
        message.CopyTo(plain.AsSpan(confounder.Length));
        try
        {
            if (profile == Rc4)
            {
                byte[] signingKey = HMACMD5.HashData(key, Rc4Usage(usage));
                byte[] checksum = HMACMD5.HashData(signingKey, plain);
                byte[] rc4Key = HMACMD5.HashData(signingKey, checksum);
                byte[] raw = LegacyKerberosCrypto.Rc4(rc4Key, plain);
                CryptographicOperations.ZeroMemory(signingKey);
                CryptographicOperations.ZeroMemory(rc4Key);
                return [.. checksum, .. raw];
            }

            if (usage == 0)
                throw new KerberosException(KerberosErrorCode.EncryptionTypeUnsupported, "The encryption profile requires a key usage.");
            byte[] encryptionKey = DeriveKey(profile.Type, key, Usage(usage, 0xAA));
            byte[] encrypted;
            try
            {
                encrypted = profile == Des3
                    ? TransformDes(encryptionKey, plain, true)
                    : EncryptAesCts(encryptionKey, plain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encryptionKey);
            }
            byte[] input = IsSha2(profile) ? [.. AesIv, .. encrypted] : plain;
            return [.. encrypted, .. ChecksumBytes(input, new(profile.Type, key), usage, 0x55)];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    private static byte[] ChecksumBytes(ReadOnlySpan<byte> message, EncryptionKey key, uint usage, byte purpose)
    {
        EncryptionProfile profile = GetProfile(key.Type);
        if (profile == Rc4)
        {
            byte[] derived = HMACMD5.HashData(key.Value, "signaturekey\0"u8);
            using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
            hash.AppendData(Rc4Usage(usage));
            hash.AppendData(message);
            byte[] checksum = HMACMD5.HashData(derived, hash.GetHashAndReset());
            CryptographicOperations.ZeroMemory(derived);
            return checksum;
        }

        byte[] signingKey = DeriveKey(key.Type, key.Value, Usage(usage, purpose));
        try { return HashData(profile.Hash, signingKey, message)[..profile.ChecksumSize]; }
        finally { CryptographicOperations.ZeroMemory(signingKey); }
    }

    private static byte[] Sha2Kdf(HashAlgorithmName hash, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, int keySize)
    {
        byte[] input = new byte[sizeof(uint) + label.Length + 1 + context.Length + sizeof(uint)];
        BinaryPrimitives.WriteUInt32BigEndian(input, 1);
        label.CopyTo(input.AsSpan(sizeof(uint)));
        context.CopyTo(input.AsSpan(sizeof(uint) + 1 + label.Length));
        BinaryPrimitives.WriteInt32BigEndian(input.AsSpan(input.Length - sizeof(uint)), keySize * 8);
        return HashData(hash, key, input)[..keySize];
    }

    private static byte[] HashData(HashAlgorithmName algorithm, ReadOnlySpan<byte> key, ReadOnlySpan<byte> input)
    {
        if (algorithm == HashAlgorithmName.SHA256)
            return HMACSHA256.HashData(key, input);
        if (algorithm == HashAlgorithmName.SHA384)
            return HMACSHA384.HashData(key, input);
        return HMACSHA1.HashData(key, input);
    }

    private static byte[] EncryptAesCts(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext)
    {
        int padded = checked((plaintext.Length + 15) / 16 * 16);
        byte[] input = new byte[padded];
        byte[] encrypted;
        try
        {
            plaintext.CopyTo(input);
            using Aes aes = Aes.Create();
            aes.SetKey(key);
            encrypted = aes.EncryptCbc(input, AesIv, PaddingMode.None);
        }
        finally { CryptographicOperations.ZeroMemory(input); }
        if (encrypted.Length == 16)
            return encrypted;

        int last = encrypted.Length - 16;
        int previous = last - 16;
        Span<byte> tail = stackalloc byte[16];
        encrypted.AsSpan(last).CopyTo(tail);
        encrypted.AsSpan(previous, 16).CopyTo(encrypted.AsSpan(last));
        tail.CopyTo(encrypted.AsSpan(previous));
        return encrypted.AsSpan(0, plaintext.Length).ToArray();
    }

    private static byte[] DecryptAesCts(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext)
    {
        using Aes aes = Aes.Create();
        aes.SetKey(key);
        if (ciphertext.Length == 16)
            return aes.DecryptCbc(ciphertext, AesIv, PaddingMode.None);

        int tailLength = (ciphertext.Length - 1) % 16 + 1;
        int offset = ciphertext.Length - tailLength - 16;
        byte[] cbc = new byte[offset + 32];
        ciphertext[..offset].CopyTo(cbc);
        ReadOnlySpan<byte> last = ciphertext.Slice(offset, 16);
        Span<byte> penultimate = cbc.AsSpan(offset, 16);
        aes.DecryptEcb(last, penultimate, PaddingMode.None);
        ciphertext[(offset + 16)..].CopyTo(penultimate);
        last.CopyTo(cbc.AsSpan(offset + 16));
        byte[] padded = aes.DecryptCbc(cbc, AesIv, PaddingMode.None);
        byte[] result = padded.AsSpan(0, ciphertext.Length).ToArray();
        CryptographicOperations.ZeroMemory(padded);
        return result;
    }

    private static byte[] TransformDes(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input, bool encrypt)
    {
        if (DesCompatibility.IsRepeated(key))
            return DesCompatibility.TransformRepeated(key, input, encrypt);
        using TripleDES des = TripleDES.Create();
        des.SetKey(key);
        return encrypt ? des.EncryptCbc(input, DesIv, PaddingMode.None) : des.DecryptCbc(input, DesIv, PaddingMode.None);
    }

    private static byte[] Usage(uint usage, byte purpose)
    {
        byte[] result = new byte[5];
        BinaryPrimitives.WriteUInt32BigEndian(result, usage);
        result[4] = purpose;
        return result;
    }

    private static byte[] Rc4Usage(uint usage)
    {
        usage = usage switch { 3 or 9 => 8, 23 => 13, _ => usage };
        if (usage >= 1u << 28)
            throw new ArgumentOutOfRangeException(nameof(usage));
        byte[] result = new byte[4];
        int index = 0;
        while (usage >= 128)
        {
            result[index++] = (byte)(usage | 0x80);
            usage >>= 7;
        }
        result[index] = (byte)usage;
        return result;
    }

    private static bool IsSha2(EncryptionProfile profile) => profile == Aes128Sha2 || profile == Aes256Sha2;

    private static byte OddParity(byte value)
        => (byte)((value & 0xFE) | ((BitOperations.PopCount((uint)(value & 0xFE)) + 1) & 1));

    private static void ValidateKey(EncryptionProfile profile, ReadOnlySpan<byte> key)
    {
        if (key.Length != profile.KeySize)
            throw new KerberosException(KerberosErrorCode.BadIntegrity,
                $"Encryption type {profile.Name} needs a {profile.KeySize}-byte key. Received {key.Length} bytes.");
    }

    private static void VerifyIntegrity(ReadOnlySpan<byte> checksum, ReadOnlySpan<byte> expected)
    {
        if (!CryptographicOperations.FixedTimeEquals(checksum, expected))
            throw new KerberosException(KerberosErrorCode.BadIntegrity, "Kerberos integrity verification failed.");
    }
}
