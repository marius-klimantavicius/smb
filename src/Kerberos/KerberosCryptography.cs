using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using static Smb.Kerberos.KerberosIana.PreauthenticationType;

namespace Smb.Kerberos;

public sealed record EncryptionProfile : IEncryptionType
{
    public EncryptionType Type { get; init; }
    public string Name { get; init; }
    public int KeySize { get; init; }
    public int SeedSize { get; init; }
    public int ConfounderSize { get; init; }
    public int ChecksumSize { get; init; }
    public int ChecksumType { get; init; }
    public HashAlgorithmName Hash { get; init; }
    public int DefaultIterations { get; init; }

    public int CipherBlockBits => Type switch { EncryptionType.Des3CbcSha1 => 64, EncryptionType.Rc4Hmac => 8, _ => 128, };

    public int MessageBlockSize => Type == EncryptionType.Des3CbcSha1 ? 8 : 1;
    public int ReportedKeySize => Type == EncryptionType.Aes256CtsHmacSha384 ? SeedSize : KeySize;
    public int KeySeedBits => SeedSize * 8;
    public int IntegrityBits => ChecksumSize * 8;
    public string DefaultParameters => DefaultIterations == 0 ? string.Empty : DefaultIterations.ToString("x8");

    public EncryptionProfile(EncryptionType type, string name, int keySize, int seedSize, int confounderSize, int checksumSize, int checksumType, HashAlgorithmName hash, int defaultIterations)
    {
        Type = type;
        Name = name;
        KeySize = keySize;
        SeedSize = seedSize;
        ConfounderSize = confounderSize;
        ChecksumSize = checksumSize;
        ChecksumType = checksumType;
        Hash = hash;
        DefaultIterations = defaultIterations;
    }

    public byte[] StringToKey(string password, string salt, string? parameters = null) => KerberosCryptography.StringToKey(Type, password, salt, ParseStringToKeyParameters(parameters)).Value;

    /// <inheritdoc/>
    public byte[] StringToKeyWithSaltBytes(string password, ReadOnlySpan<byte> salt, string? parameters = null) => KerberosCryptography.StringToKey(Type, password, salt, ParseStringToKeyParameters(parameters)).Value;

    public byte[] RandomToKey(ReadOnlySpan<byte> seed) => KerberosCryptography.RandomToKey(Type, seed);
    public byte[] DeriveKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label) => KerberosCryptography.DeriveKey(Type, key, label);
    public byte[] DeriveRandom(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label) => KerberosCryptography.DeriveRandom(Type, key, label);

    public (byte[] NextIv, byte[] Ciphertext) EncryptData(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data) => KerberosCryptography.EncryptData(Type, key, data);

    public (byte[] NextIv, byte[] Ciphertext) EncryptMessage(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, uint usage) => KerberosCryptography.EncryptMessage(KerberosCryptography.GetProfile(Type), message, key, usage);

    public byte[] DecryptData(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data) => KerberosCryptography.DecryptData(Type, key, data);

    public byte[] DecryptMessage(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, uint usage) => KerberosCryptography.DecryptMessage(KerberosCryptography.GetProfile(Type), ciphertext, key, usage);

    public bool VerifyIntegrity(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> plaintext, uint usage)
        => KerberosCryptography.VerifyMessageIntegrity(KerberosCryptography.GetProfile(Type), key, ciphertext, plaintext, usage);

    public byte[] GetChecksumHash(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, uint usage) => KerberosCryptography.ChecksumBytes(KerberosCryptography.GetProfile(Type), data, key, usage);

    public bool VerifyChecksum(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> checksum, uint usage) => CryptographicOperations.FixedTimeEquals(checksum, GetChecksumHash(key, data, usage));

    /// <inheritdoc/>
    public Func<HashAlgorithm> GetHashFunc() => IEncryptionType.CreateHashFactory(Hash);

    private uint? ParseStringToKeyParameters(string? parameters)
    {
        if (Type == EncryptionType.Des3CbcSha1 && !string.IsNullOrEmpty(parameters))
            throw new ArgumentException("Triple DES string-to-key parameters must be empty.", nameof(parameters));

        return Type is EncryptionType.Des3CbcSha1 or EncryptionType.Rc4Hmac || parameters is null ? null : KerberosCryptography.ParseIterationParameters(parameters);
    }
}

public static class KerberosCryptography
{
    private static readonly EncryptionProfile Des3 = new EncryptionProfile(EncryptionType.Des3CbcSha1, "des3-cbc-sha1-kd", 24, 21, 8, 20, 12, HashAlgorithmName.SHA1, 0);
    private static readonly EncryptionProfile Aes128Sha1 = new EncryptionProfile(EncryptionType.Aes128CtsHmacSha1, "aes128-cts-hmac-sha1-96", 16, 16, 16, 12, 15, HashAlgorithmName.SHA1, 4096);
    private static readonly EncryptionProfile Aes256Sha1 = new EncryptionProfile(EncryptionType.Aes256CtsHmacSha1, "aes256-cts-hmac-sha1-96", 32, 32, 16, 12, 16, HashAlgorithmName.SHA1, 4096);
    private static readonly EncryptionProfile Aes128Sha2 = new EncryptionProfile(EncryptionType.Aes128CtsHmacSha256, "aes128-cts-hmac-sha256-128", 16, 16, 16, 16, 19, HashAlgorithmName.SHA256, 32768);
    private static readonly EncryptionProfile Aes256Sha2 = new EncryptionProfile(EncryptionType.Aes256CtsHmacSha384, "aes256-cts-hmac-sha384-192", 32, 24, 16, 24, 20, HashAlgorithmName.SHA384, 32768);
    private static readonly EncryptionProfile Rc4 = new EncryptionProfile(EncryptionType.Rc4Hmac, "rc4-hmac", 16, 16, 8, 16, -138, HashAlgorithmName.MD5, 0);
    private static readonly byte[] AesIv = new byte[16];
    private static readonly byte[] DesIv = new byte[8];

    public static EncryptionProfile GetProfile(EncryptionType type)
    {
        var profile = FindProfile(type);
        if (profile is null)
            ThrowUnsupportedEncryptionType(type);

        return profile;

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowUnsupportedEncryptionType(EncryptionType type) => throw UnsupportedEncryptionType(type);
    }

    public static EncryptionProfile GetChecksumProfile(int type)
    {
        var profile = type switch
        {
            12 => Des3,
            15 => Aes128Sha1,
            16 => Aes256Sha1,
            19 => Aes128Sha2,
            20 => Aes256Sha2,
            -138 => Rc4,
            _ => null,
        };
        if (profile is null)
            ThrowUnsupportedChecksumType(type);

        return profile;

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowUnsupportedChecksumType(int type) => throw new KerberosException(KerberosErrorCode.EncryptionTypeUnsupported, $"Unknown or unsupported checksum type {type}.");
    }

    /// <inheritdoc cref="GenerateKey(IEncryptionType)"/>
    public static EncryptionKey GenerateKey(EncryptionType type) => GenerateKey(GetProfile(type));

    /// <summary>Creates a protocol key by passing a cryptographically random seed to the profile's random-to-key operation.</summary>
    public static EncryptionKey GenerateKey(IEncryptionType profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (profile is EncryptionProfile)
            profile = GetProfile(profile.Type);

        // AES-256-SHA384 uses a full-size protocol key and shorter integrity derivation output.
        var seedSize = ReferenceEquals(profile, Aes256Sha2) ? profile.KeySize : BytesFromBits(profile.KeySeedBits);
        var seed = RandomNumberGenerator.GetBytes(seedSize);

        try
        {
            var value = profile.RandomToKey(seed);
            if (value.Length != profile.KeySize)
            {
                CryptographicOperations.ZeroMemory(value);
                throw new CryptographicException("Random-to-key returned an invalid key length.");
            }

            return new EncryptionKey(profile.Type, value);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    public static byte[] RandomToKey(EncryptionType type, ReadOnlySpan<byte> seed)
    {
        var profile = GetProfile(type);
        if (profile == Rc4)
            return LegacyKerberosCrypto.Md4(seed);
        if (profile != Des3)
            return seed.ToArray();

        if (seed.Length != Des3.SeedSize)
            throw new ArgumentException("A triple DES seed must be 21 bytes.", nameof(seed));

        var key = new byte[Des3.KeySize];
        for (var segment = 0; segment < 3; segment++)
        {
            var source = seed.Slice(segment * 7, 7);
            var destination = key.AsSpan(segment * 8, 8);
            byte last = 0;
            for (var index = 0; index < source.Length; index++)
            {
                last |= (byte)((source[index] & 1) << (index + 1));
                destination[index] = OddParity(source[index]);
            }

            destination[7] = OddParity(last);

            var subkey = destination.ToArray();
            if (DES.IsWeakKey(subkey) || DES.IsSemiWeakKey(subkey))
                destination[7] ^= 0xF0;

            CryptographicOperations.ZeroMemory(subkey);
        }

        return key;
    }

    public static EncryptionKey StringToKey(EncryptionType type, string password, string salt, uint? iterations = null)
    {
        var profile = GetProfile(type);

        // Triple DES encodes the joined text for callers of the string API.
        if (profile == Des3)
            return StringToKey(profile, password + salt, [], iterations);
        if (profile == Rc4)
            return StringToKey(profile, password, [], iterations);
        if (IsSha2(profile))
            salt ??= string.Empty;

        return StringToKey(profile, password, Encoding.UTF8.GetBytes(salt), iterations);
    }

    public static EncryptionKey StringToKey(IEncryptionType profile, string password, string salt, string? parameters = null)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return new EncryptionKey(profile.Type, profile.StringToKey(password, salt, parameters ?? profile.DefaultParameters));
    }

    /// <summary>Derives a key using the supplied profile's byte-salt operation and labels it with the profile's encryption type.</summary>
    /// <exception cref="NotSupportedException">The profile has not implemented byte-salt derivation.</exception>
    public static EncryptionKey StringToKeyWithSaltBytes(IEncryptionType profile, string password, ReadOnlySpan<byte> salt, string? parameters = null)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return new EncryptionKey(profile.Type, profile.StringToKeyWithSaltBytes(password, salt, parameters ?? profile.DefaultParameters));
    }

    /// <summary>Derives a password key using the pinned gokrb5 PA-DATA selection rules.</summary>
    /// <returns>
    /// A key labeled with <paramref name="initialType"/> and the profile used to derive it.
    /// On failure, the key is null and <c>Error</c> describes the failure. The profile is null
    /// when an enctype lookup fails and otherwise identifies the last selected profile.
    /// </returns>
    public static (EncryptionKey? Key, EncryptionProfile? Profile, Exception? Error) GetKeyFromPassword(
        string password,
        PrincipalName principal,
        string realm,
        EncryptionType initialType,
        IReadOnlyList<PreauthenticationData>? preauthenticationData = null)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(realm);

        var profile = FindProfile(initialType);
        if (profile is null)
            return (null, null, UnsupportedEncryptionType(initialType));

        uint? iterations = profile.DefaultIterations == 0 ? null : (uint)profile.DefaultIterations;
        ReadOnlyMemory<byte> salt = default;
        foreach (var data in preauthenticationData ?? [])
        {
            if (data.Type == PA_PW_SALT)
            {
                salt = data.Value;
                continue;
            }

            if (data.Type is not (PA_ETYPE_INFO or PA_ETYPE_INFO2))
                continue;

            IReadOnlyList<EncryptionTypeInfo> entries;
            try
            {
                entries = data.DecodeEncryptionTypes();
            }
            catch (Exception error) when (error is AsnContentException or OverflowException)
            {
                return (null, profile, new AsnContentException("Invalid enctype info in PA-DATA.", error));
            }

            if (entries.Count == 0)
                return (null, profile, new AsnContentException("Enctype info in PA-DATA must contain an entry."));

            var entry = entries[0];

            // The reference compares each hint with the original enctype.
            if (entry.Type != initialType)
            {
                profile = FindProfile(entry.Type);
                if (profile is null)
                    return (null, null, UnsupportedEncryptionType(entry.Type));
            }

            iterations = entry.Iterations ?? iterations;
            salt = entry.SaltBytes.GetValueOrDefault();
        }

        if (profile.DefaultIterations != 0 && !iterations.HasValue)
            return (null, profile, new FormatException("AES string-to-key parameters must contain four bytes."));

        if (salt.IsEmpty)
            salt = Encoding.UTF8.GetBytes(principal.GetSalt(realm));

        try
        {
            var key = StringToKey(profile, password, salt.Span, iterations);
            return (key with { Type = initialType }, profile, null);
        }
        catch (Exception error) when (error is ArgumentException or CryptographicException or KerberosException or OverflowException)
        {
            return (null, profile, error);
        }
    }

    public static byte[] DerivePbkdf2(EncryptionType type, string password, string salt, uint iterations)
    {
        var profile = GetProfile(type);
        if (profile.DefaultIterations == 0)
            throw new KerberosException(KerberosErrorCode.EncryptionTypeUnsupported, "The profile does not derive keys using PBKDF2.");

        return DerivePbkdf2(profile, password, Encoding.UTF8.GetBytes(salt), iterations);
    }

    public static byte[] DerivePbkdf2(IEncryptionType profile, string password, ReadOnlySpan<byte> salt, uint iterations)
    {
        ArgumentNullException.ThrowIfNull(profile);

        var iterationCount = checked((int)Math.Max(iterations, 1));
        ArgumentNullException.ThrowIfNull(password);
        return DerivePbkdf2(password, salt, iterationCount, profile.Hash, profile.KeySize);
    }

    /// <summary>Derives an RFC 8009 key using the supplied salt bytes and eight hexadecimal parameter digits.</summary>
    /// <remarks>Use <see cref="Sha2Salt(string, ReadOnlySpan{byte})"/> to add an enctype prefix when required.</remarks>
    public static byte[] Sha2StringToKey(IEncryptionType profile, string password, ReadOnlySpan<byte> salt, string parameters) => Sha2StringToKeyIter(profile, password, salt, ParseIterationParameters(parameters));

    /// <summary>Derives an RFC 8009 key using the supplied salt bytes and iteration count.</summary>
    /// <remarks>Passes the PBKDF2 output to the profile's RandomToKey and derives the key with the kerberos label.</remarks>
    public static byte[] Sha2StringToKeyIter(IEncryptionType profile, string password, ReadOnlySpan<byte> salt, long iterations)
    {
        var seed = Sha2StringToPbkdf2(profile, password, salt, iterations);
        try
        {
            var temporaryKey = profile.RandomToKey(seed);
            byte[]? key = null;

            try
            {
                return key = profile.DeriveKey(temporaryKey, "kerberos"u8);
            }
            finally
            {
                if (!ReferenceEquals(temporaryKey, key))
                    CryptographicOperations.ZeroMemory(temporaryKey);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>Computes the PBKDF2 seed for RFC 8009 using the supplied salt bytes and profile's hash.</summary>
    /// <remarks>Counts below one use one iteration. Positive counts must fit in an Int32.</remarks>
    public static byte[] Sha2StringToPbkdf2(IEncryptionType profile, string password, ReadOnlySpan<byte> salt, long iterations)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(password);

        var iterationCount = checked((int)Math.Max(iterations, 1));
        var keySize = profile.ReportedKeySize;
        if (profile.Type == EncryptionType.Aes256CtsHmacSha384)
            keySize = Aes256Sha2.KeySize;

        ArgumentOutOfRangeException.ThrowIfNegative(keySize);
        return profile is EncryptionProfile builtIn && IsSha2(builtIn) ? DerivePbkdf2(password, salt, iterationCount, profile.Hash, keySize) : DerivePbkdf2(profile, password, salt, iterationCount, keySize);
    }

    public static uint ParseIterationParameters(string parameters)
    {
        var bytes = Convert.FromHexString(parameters);
        if (bytes.Length != sizeof(uint))
            throw new FormatException("Kerberos string-to-key parameters must contain four bytes.");

        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    /// <summary>Parses RFC 8009 string-to-key parameters, returning the default iteration count on failure.</summary>
    public static bool TryParseSha2IterationParameters(string? parameters, out uint iterations)
    {
        iterations = (uint)Aes128Sha2.DefaultIterations;
        if (parameters?.Length != 2 * sizeof(uint))
            return false;

        Span<byte> bytes = stackalloc byte[sizeof(uint)];
        if (Convert.FromHexString(parameters.AsSpan(), bytes, out _, out _) != System.Buffers.OperationStatus.Done)
            return false;

        iterations = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        return true;
    }

    public static string FormatIterationParameters(uint iterations) => iterations.ToString("x8", System.Globalization.CultureInfo.InvariantCulture);

    public static string Sha2Salt(EncryptionProfile profile, string salt) => profile.Name + "\0" + salt;

    /// <summary>Prepends the UTF-8 enctype name and a NUL byte to the supplied salt.</summary>
    public static byte[] Sha2Salt(string enctypeName, ReadOnlySpan<byte> salt) => Sha2Salt(Encoding.UTF8.GetBytes(enctypeName), salt);

    /// <summary>Prepends the enctype name bytes and a NUL byte to the supplied salt.</summary>
    public static byte[] Sha2Salt(ReadOnlySpan<byte> enctypeName, ReadOnlySpan<byte> salt)
    {
        var prefixedSalt = new byte[checked(enctypeName.Length + 1 + salt.Length)];
        enctypeName.CopyTo(prefixedSalt);
        salt.CopyTo(prefixedSalt.AsSpan(enctypeName.Length + 1));
        return prefixedSalt;
    }

    public static byte[] ChecksumUsage(uint usage) => Usage(usage, 0x99);

    public static byte[] EncryptionUsage(uint usage) => Usage(usage, 0xAA);

    public static byte[] IntegrityUsage(uint usage) => Usage(usage, 0x55);

    public static byte[] MicrosoftMessageType(uint usage) => Rc4Usage(usage);

    public static byte[] DeriveKey(EncryptionType type, ReadOnlySpan<byte> baseKey, ReadOnlySpan<byte> label)
    {
        var profile = GetProfile(type);
        if (profile == Rc4)
            return HMACMD5.HashData(baseKey, label);

        if (IsSha2(profile))
        {
            var longKey = profile == Aes256Sha2 && (label.SequenceEqual("kerberos"u8) || (!label.IsEmpty && label[^1] == 0xAA));
            return Sha2Kdf(profile, baseKey, label, [], longKey ? 32 : profile.SeedSize);
        }

        var random = DeriveRandom(type, baseKey, label);
        try
        {
            return RandomToKey(type, random);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(random);
        }
    }

    public static byte[] DeriveRandom(EncryptionType type, ReadOnlySpan<byte> baseKey, ReadOnlySpan<byte> label)
    {
        var profile = GetProfile(type);
        if (IsSha2(profile))
            return Sha2Kdf(profile, baseKey, "prf"u8, label, profile == Aes256Sha2 ? 6 : 4);

        ValidateKey(profile, baseKey);

        var current = NFold(label, profile.CipherBlockBits / 8);
        var output = new byte[profile.SeedSize];
        if (profile == Rc4)
        {
            for (var offset = 0; offset < output.Length; offset++)
            {
                var next = LegacyKerberosCrypto.Rc4(baseKey, current);
                CryptographicOperations.ZeroMemory(current);
                current = next;
                output[offset] = current[0];
            }

            CryptographicOperations.ZeroMemory(current);
            return output;
        }

        if (profile == Des3 && DesCompatibility.IsRepeated(baseKey))
        {
            for (var offset = 0; offset < output.Length; offset += current.Length)
            {
                var next = DesCompatibility.TransformRepeated(baseKey, current, true);
                CryptographicOperations.ZeroMemory(current);
                current = next;
                current.AsSpan(0, Math.Min(current.Length, output.Length - offset)).CopyTo(output.AsSpan(offset));
            }

            CryptographicOperations.ZeroMemory(current);
            return output;
        }

        using SymmetricAlgorithm cipher = profile == Des3 ? TripleDES.Create() : Aes.Create();
        cipher.SetKey(baseKey);
        for (var offset = 0; offset < output.Length; offset += current.Length)
        {
            cipher.EncryptEcb(current, current, PaddingMode.None);
            current.AsSpan(0, Math.Min(current.Length, output.Length - offset)).CopyTo(output.AsSpan(offset));
        }

        CryptographicOperations.ZeroMemory(current);
        return output;
    }

    public static byte[] PseudoRandom(EncryptionType type, ReadOnlySpan<byte> key, ReadOnlySpan<byte> input) => PseudoRandom(GetProfile(type), key, input);

    public static byte[] PseudoRandom(IEncryptionType profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> input)
    {
        ArgumentNullException.ThrowIfNull(profile);

        var hash = CryptographicOperations.HashData(profile.Hash, input);
        var randomKey = profile.DeriveKey(key, "prf"u8);

        try
        {
            return profile.EncryptData(randomKey, hash.AsSpan(0, profile.MessageBlockSize)).Ciphertext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(randomKey);
        }
    }

    public static (byte[] NextIv, byte[] Ciphertext) EncryptData(EncryptionType type, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        var profile = GetProfile(type);
        ValidateKey(profile, key);
        if (profile == Rc4)
            return ([], LegacyKerberosCrypto.Rc4(key, data));

        if (profile == Des3)
        {
            var padded = ZeroPad(data, 8);
            try
            {
                return EncryptBlockCipher(profile, key, padded);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(padded);
            }
        }

        if (data.IsEmpty)
            return ([], []);

        return EncryptBlockCipher(profile, key, data);
    }

    public static byte[] DecryptData(EncryptionType type, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        var profile = GetProfile(type);
        ValidateKey(profile, key);
        if (profile == Rc4)
            return LegacyKerberosCrypto.Rc4(key, data);
        if (data.Length < profile.CipherBlockBits / 8)
            ThrowShortCiphertext();

        return profile == Des3 ? TransformDes(key, data, false) : DecryptAesCts(key, data);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortCiphertext() => throw new KerberosException(KerberosErrorCode.BadIntegrity, "Ciphertext is shorter than one block.");
    }

    public static byte[] ZeroPad(ReadOnlySpan<byte> data, int blockSize)
    {
        ValidatePaddingInput(data, blockSize);

        var padding = (blockSize - data.Length % blockSize) % blockSize;
        var padded = new byte[checked(data.Length + padding)];
        data.CopyTo(padded);
        return padded;
    }

    public static byte[] Pkcs7Pad(ReadOnlySpan<byte> data, int blockSize)
    {
        ValidatePaddingInput(data, blockSize);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(blockSize, byte.MaxValue);

        var padding = blockSize - data.Length % blockSize;
        var padded = new byte[checked(data.Length + padding)];
        data.CopyTo(padded);
        padded.AsSpan(data.Length).Fill((byte)padding);
        return padded;
    }

    public static byte[] Pkcs7Unpad(ReadOnlySpan<byte> data, int blockSize)
    {
        ValidatePaddingInput(data, blockSize);
        int padding = data[^1];
        if (data.Length % blockSize != 0 || padding == 0 || padding > data.Length || data[^padding..].ContainsAnyExcept((byte)padding))
            throw new FormatException("Invalid PKCS#7 padding.");

        return data[..^padding].ToArray();
    }

    /// <summary>Folds the input to the specified number of bytes using the RFC 3961 construction.</summary>
    public static byte[] NFold(ReadOnlySpan<byte> input, int outputLength)
    {
        if (input.IsEmpty)
            throw new ArgumentException("The input cannot be empty.", nameof(input));

        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(outputLength);
        return NFoldCore(input, outputLength * 8L);
    }

    /// <summary>Folds the input using the specified bit count, returning only whole bytes.</summary>
    /// <remarks>The full bit count determines the least common multiple used by gokrb5.</remarks>
    /// <exception cref="ArgumentException"><paramref name="input"/> is empty.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputBits"/> is zero or negative.</exception>
    public static byte[] NFoldBits(ReadOnlySpan<byte> input, int outputBits)
    {
        if (input.IsEmpty)
            ThrowEmptyInput();

        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(outputBits);
        return NFoldCore(input, outputBits);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowEmptyInput() => throw new ArgumentException("The input cannot be empty.", nameof(input));
    }

    public static KerberosChecksum Checksum(ReadOnlySpan<byte> message, EncryptionKey key, uint usage) => Checksum(GetProfile(key.Type), message, key, usage);

    public static KerberosChecksum Checksum(IEncryptionType profile, ReadOnlySpan<byte> message, EncryptionKey key, uint usage)
    {
        ValidateKeyType(profile, key);
        return new KerberosChecksum(profile.ChecksumType, profile.GetChecksumHash(key.Value, message, usage));
    }

    public static bool VerifyChecksum(ReadOnlySpan<byte> message, EncryptionKey key, uint usage, KerberosChecksum checksum)
    {
        var profile = GetChecksumProfile(checksum.Type);
        return profile.VerifyChecksum(key.Value, message, checksum.Value, usage);
    }

    public static bool VerifyChecksum(IEncryptionType profile, ReadOnlySpan<byte> message, EncryptionKey key, uint usage, KerberosChecksum checksum)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return key.Type == profile.Type && checksum.Type == profile.ChecksumType && profile.VerifyChecksum(key.Value, message, checksum.Value, usage);
    }

    public static EncryptedData Encrypt(ReadOnlySpan<byte> message, EncryptionKey key, uint usage, uint keyVersion = 0) => EncryptWithNextIv(message, key, usage, keyVersion).Data;

    public static EncryptedData Encrypt(IEncryptionType profile, ReadOnlySpan<byte> message, EncryptionKey key, uint usage, uint keyVersion = 0) => EncryptWithNextIv(profile, message, key, usage, keyVersion).Data;

    /// <summary>Encrypts an authenticated Kerberos envelope and returns the cipher's next IV.</summary>
    public static (byte[] NextIv, EncryptedData Data) EncryptWithNextIv(ReadOnlySpan<byte> message, EncryptionKey key, uint usage, uint keyVersion = 0)
        => EncryptWithNextIv(GetProfile(key.Type), message, key, usage, keyVersion);

    /// <summary>Uses the supplied profile to encrypt an authenticated envelope and return its next IV.</summary>
    public static (byte[] NextIv, EncryptedData Data) EncryptWithNextIv(IEncryptionType profile, ReadOnlySpan<byte> message, EncryptionKey key, uint usage, uint keyVersion = 0)
    {
        ValidateKeyType(profile, key);

        var (nextIv, ciphertext) = profile.EncryptMessage(key.Value, message, usage);
        return (nextIv, new EncryptedData(key.Type, keyVersion, ciphertext));
    }

    public static byte[] Decrypt(EncryptedData data, EncryptionKey key, uint usage) => Decrypt(data.Cipher, key, usage);

    public static byte[] Decrypt(ReadOnlySpan<byte> ciphertext, EncryptionKey key, uint usage) => DecryptMessage(GetProfile(key.Type), ciphertext, key.Value, usage);

    public static byte[] Decrypt(IEncryptionType profile, EncryptedData data, EncryptionKey key, uint usage)
    {
        ValidateKeyType(profile, key);
        if (data.Type != profile.Type)
            ThrowDataTypeMismatch();

        return profile.DecryptMessage(key.Value, data.Cipher, usage);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowDataTypeMismatch() => throw new KerberosException(KerberosErrorCode.BadIntegrity, "The encrypted data and profile have different encryption types.");
    }

    public static byte[] Decrypt(IEncryptionType profile, ReadOnlySpan<byte> ciphertext, EncryptionKey key, uint usage)
    {
        ValidateKeyType(profile, key);
        return profile.DecryptMessage(key.Value, ciphertext, usage);
    }

    public static byte[] GetKeyedHash(IEncryptionType profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> label)
    {
        ArgumentNullException.ThrowIfNull(profile);

        var derived = profile.DeriveKey(key, label);
        try
        {
            return CryptographicOperations.HmacData(profile.Hash, derived, data)[..BytesFromBits(profile.IntegrityBits)];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
        }
    }

    public static byte[] GetIntegrityHash(IEncryptionType profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, uint usage) => GetKeyedHash(profile, key, data, IntegrityUsage(usage));

    /// <summary>Computes the common usage-derived Kerberos checksum hash.</summary>
    public static byte[] GetChecksumHash(IEncryptionType profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, uint usage)
    {
        ArgumentNullException.ThrowIfNull(profile);

        var label = ChecksumUsage(usage);
        if (profile is EncryptionProfile)
            return GetKeyedHash(profile, key, data, label);

        var derived = profile.DeriveKey(key, label);
        try
        {
            return HashChecksum(profile, derived, data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
        }
    }

    /// <summary>Verifies a raw checksum using the common usage-derived HMAC construction.</summary>
    /// <remarks>
    /// Uses the profile's key derivation and hash factory.
    /// Returns false if the computation throws a KerberosException or CryptographicException.
    /// </remarks>
    public static bool VerifyChecksum(IEncryptionType profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> checksum, uint usage)
    {
        try
        {
            return CryptographicOperations.FixedTimeEquals(checksum, GetChecksumHash(profile, key, data, usage));
        }
        catch (Exception error) when (error is KerberosException or CryptographicException)
        {
            return false;
        }
    }

    /// <summary>Computes the RFC 8009 integrity tag over the supplied IV and encrypted body.</summary>
    public static byte[] GetIntegrityHash(IEncryptionType profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> ciphertext, uint usage)
        => GetIntegrityHash(profile, key, iv.IsEmpty ? ciphertext : [.. iv, .. ciphertext], usage);

    /// <summary>Verifies the RFC 8009 trailing tag over the initial zero IV and the supplied encrypted body.</summary>
    public static bool VerifyRfc8009Integrity(IEncryptionType profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, uint usage)
    {
        ArgumentNullException.ThrowIfNull(profile);

        var tagSize = BytesFromBits(profile.IntegrityBits);
        if (ciphertext.Length < tagSize)
            return false;

        return VerifyIntegrityTag(profile, key, ciphertext[^tagSize..], ciphertext[..^tagSize], usage, new byte[profile.ConfounderSize]);
    }

    /// <summary>Verifies the RFC 3961 trailing tag against the supplied plaintext.</summary>
    public static bool VerifyRfc3961Integrity(IEncryptionType profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> plaintext, uint usage)
    {
        ArgumentNullException.ThrowIfNull(profile);

        var tagSize = BytesFromBits(profile.IntegrityBits);
        return ciphertext.Length >= tagSize && VerifyIntegrityTag(profile, key, ciphertext[^tagSize..], plaintext, usage, []);
    }

    public static byte[] Sha2Kdf(IEncryptionType profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, int keySize)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(keySize);
        return Sha2KdfBits(profile, key, label, context, checked(keySize * 8));
    }

    /// <summary>Derives a key with the RFC 8009 HMAC construction using the supplied bit length.</summary>
    /// <remarks>The encoded length is in bits. The result contains the complete bytes of the requested length.</remarks>
    public static byte[] Sha2KdfBits(IEncryptionType profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, int keyBits)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentOutOfRangeException.ThrowIfNegative(keyBits);

        var input = new byte[checked(sizeof(uint) + label.Length + 1 + context.Length + sizeof(uint))];
        BinaryPrimitives.WriteUInt32BigEndian(input, 1);
        label.CopyTo(input.AsSpan(sizeof(uint)));
        context.CopyTo(input.AsSpan(sizeof(uint) + 1 + label.Length));
        BinaryPrimitives.WriteInt32BigEndian(input.AsSpan(input.Length - sizeof(uint)), keyBits);

        var hash = CryptographicOperations.HmacData(profile.Hash, key, input);
        var keySize = keyBits / 8;
        ArgumentOutOfRangeException.ThrowIfGreaterThan(keySize, hash.Length, nameof(keyBits));
        return hash[..keySize];
    }

    /// <summary>Derives an RFC 3961 seed by feeding the profile's raw ciphertext back into encryption.</summary>
    /// <remarks>
    /// The label is folded using the full cipher block bit count. Encryption runs at least once, and the
    /// returned array contains the whole bytes of the requested seed length. Profile exceptions propagate.
    /// </remarks>
    /// <exception cref="CryptographicException">Encryption returned an empty ciphertext while seed bytes were still needed.</exception>
    public static byte[] DeriveRfc3961Random(IEncryptionType profile, ReadOnlySpan<byte> baseKey, ReadOnlySpan<byte> label)
    {
        ArgumentNullException.ThrowIfNull(profile);

        var blockBits = profile.CipherBlockBits;
        var seedBits = profile.KeySeedBits;
        var ciphertext = NFoldBits(label, blockBits);
        ArgumentOutOfRangeException.ThrowIfNegative(seedBits);

        var seed = new byte[seedBits / 8];
        var offset = 0;

        try
        {
            do
            {
                (_, ciphertext) = profile.EncryptData(baseKey, ciphertext);
                if (ciphertext.Length == 0 && offset < seed.Length)
                    ThrowEmptyCiphertext();

                var count = Math.Min(ciphertext.Length, seed.Length - offset);
                ciphertext.AsSpan(0, count).CopyTo(seed.AsSpan(offset));
                offset += count;
            } while (offset < seed.Length);

            return seed;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(seed);
            throw;
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowEmptyCiphertext() => throw new CryptographicException("RFC 3961 derivation needs more seed bytes, but the profile returned empty ciphertext.");
    }

    /// <summary>Derives a seed through the profile and returns its random-to-key result.</summary>
    public static byte[] DeriveRfc3961Key(IEncryptionType profile, ReadOnlySpan<byte> baseKey, ReadOnlySpan<byte> label)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return profile.RandomToKey(profile.DeriveRandom(baseKey, label));
    }

    internal static bool IsSupported(EncryptionType type) => FindProfile(type) is not null;

    internal static EncryptionKey StringToKey(EncryptionType type, string password, ReadOnlySpan<byte> salt, uint? iterations) => StringToKey(GetProfile(type), password, salt, iterations);

    internal static byte[] DecryptMessage(EncryptionProfile profile, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, uint usage)
    {
        if (ciphertext.Length < profile.ConfounderSize + profile.ChecksumSize)
            ThrowShortMessage();

        ValidateKey(profile, key);
        byte[] plain;
        if (profile == Rc4)
        {
            var checksum = ciphertext[..profile.ChecksumSize];
            var signingKey = HMACMD5.HashData(key, Rc4Usage(usage));

            try
            {
                var encryptionKey = HMACMD5.HashData(signingKey, checksum);
                try
                {
                    plain = LegacyKerberosCrypto.Rc4(encryptionKey, ciphertext[profile.ChecksumSize..]);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(encryptionKey);
                }

                try
                {
                    ThrowIfIntegrityInvalid(CryptographicOperations.FixedTimeEquals(checksum, HMACMD5.HashData(signingKey, plain)));
                    return plain.AsSpan(profile.ConfounderSize).ToArray();
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plain);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(signingKey);
            }
        }

        var sha2 = IsSha2(profile);
        if (sha2)
            ThrowIfIntegrityInvalid(VerifyMessageIntegrity(profile, key, ciphertext, [], usage));

        var blockKey = DeriveKey(profile.Type, key, EncryptionUsage(usage));
        try
        {
            plain = DecryptData(profile.Type, blockKey, ciphertext[..^profile.ChecksumSize]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blockKey);
        }

        try
        {
            if (!sha2)
                ThrowIfIntegrityInvalid(VerifyMessageIntegrity(profile, key, ciphertext, plain, usage));

            return plain.AsSpan(profile.ConfounderSize).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static void ThrowIfIntegrityInvalid(bool verified)
        {
            if (!verified)
                ThrowIntegrityFailure();
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowIntegrityFailure() => throw new KerberosException(KerberosErrorCode.BadIntegrity, "Kerberos integrity verification failed.");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortMessage() => throw new KerberosException(KerberosErrorCode.BadIntegrity, "Encrypted message is too short.");
    }

    internal static bool VerifyMessageIntegrity(EncryptionProfile profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> plaintext, uint usage)
    {
        if (key.Length != profile.KeySize || ciphertext.Length < profile.ConfounderSize + profile.ChecksumSize)
            return false;

        var encryptedLength = ciphertext.Length - profile.ChecksumSize;
        if (IsSha2(profile))
            return CryptographicOperations.FixedTimeEquals(ciphertext[encryptedLength..], GetIntegrityHash(profile, key, AesIv, ciphertext[..encryptedLength], usage));
        if (plaintext.Length != encryptedLength || (profile == Des3 && encryptedLength % profile.MessageBlockSize != 0))
            return false;
        if (profile != Rc4)
            return CryptographicOperations.FixedTimeEquals(ciphertext[encryptedLength..], GetIntegrityHash(profile, key, plaintext, usage));

        var signingKey = HMACMD5.HashData(key, Rc4Usage(usage));
        try
        {
            return CryptographicOperations.FixedTimeEquals(ciphertext[..profile.ChecksumSize], HMACMD5.HashData(signingKey, plaintext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signingKey);
        }
    }

    internal static (byte[] NextIv, byte[] Ciphertext) EncryptMessage(EncryptionProfile profile, ReadOnlySpan<byte> message, ReadOnlySpan<byte> key, uint usage)
    {
        var confounder = RandomNumberGenerator.GetBytes(profile.ConfounderSize);
        try
        {
            return EncryptMessage(profile, message, key, usage, confounder);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(confounder);
        }
    }

    internal static (byte[] NextIv, byte[] Ciphertext) EncryptMessage(EncryptionProfile profile, ReadOnlySpan<byte> message, ReadOnlySpan<byte> key, uint usage, ReadOnlySpan<byte> confounder)
    {
        ValidateKey(profile, key);
        if (confounder.Length != profile.ConfounderSize)
            ThrowInvalidConfounder();

        var length = checked(confounder.Length + message.Length);
        if (profile == Des3)
            length = checked((length + 7) / 8 * 8);

        var plain = new byte[length];
        confounder.CopyTo(plain);
        message.CopyTo(plain.AsSpan(confounder.Length));

        try
        {
            if (profile == Rc4)
            {
                var signingKey = HMACMD5.HashData(key, Rc4Usage(usage));
                var checksum = HMACMD5.HashData(signingKey, plain);
                var rc4Key = HMACMD5.HashData(signingKey, checksum);
                var raw = LegacyKerberosCrypto.Rc4(rc4Key, plain);
                CryptographicOperations.ZeroMemory(signingKey);
                CryptographicOperations.ZeroMemory(rc4Key);
                return ([], [.. checksum, .. raw]);
            }

            if (usage == 0)
                ThrowMissingUsage();

            var encryptionKey = DeriveKey(profile.Type, key, EncryptionUsage(usage));
            byte[] nextIv;
            byte[] encrypted;

            try
            {
                (nextIv, encrypted) = EncryptBlockCipher(profile, encryptionKey, plain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encryptionKey);
            }

            var integrity = IsSha2(profile) ? GetIntegrityHash(profile, key, AesIv, encrypted, usage) : GetIntegrityHash(profile, key, plain, usage);
            return (nextIv, [.. encrypted, .. integrity]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidConfounder() => throw new ArgumentException("The confounder must match the profile's confounder size.", nameof(confounder));

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowMissingUsage() => throw new KerberosException(KerberosErrorCode.EncryptionTypeUnsupported, "The encryption profile requires a key usage.");
    }

    internal static byte[] ChecksumBytes(EncryptionProfile profile, ReadOnlySpan<byte> message, ReadOnlySpan<byte> key, uint usage)
    {
        if (profile == Rc4)
        {
            var derived = HMACMD5.HashData(key, "signaturekey\0"u8);
            try
            {
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
                hash.AppendData(Rc4Usage(usage));
                hash.AppendData(message);
                return HMACMD5.HashData(derived, hash.GetHashAndReset());
            }
            finally
            {
                CryptographicOperations.ZeroMemory(derived);
            }
        }

        return GetChecksumHash(profile, key, message, usage);
    }

    private static KerberosException UnsupportedEncryptionType(EncryptionType type) => new KerberosException(KerberosErrorCode.EncryptionTypeUnsupported, $"Unknown or unsupported encryption type {(int)type}.");

    private static EncryptionProfile? FindProfile(EncryptionType type) => type switch
    {
        EncryptionType.Des3CbcSha1 => Des3,
        EncryptionType.Aes128CtsHmacSha1 => Aes128Sha1,
        EncryptionType.Aes256CtsHmacSha1 => Aes256Sha1,
        EncryptionType.Aes128CtsHmacSha256 => Aes128Sha2,
        EncryptionType.Aes256CtsHmacSha384 => Aes256Sha2,
        EncryptionType.Rc4Hmac => Rc4,
        _ => null,
    };

    private static EncryptionKey StringToKey(EncryptionProfile profile, string password, ReadOnlySpan<byte> salt, uint? iterations)
    {
        var type = profile.Type;
        if (profile == Rc4)
            return new EncryptionKey(type, LegacyKerberosCrypto.Rc4StringToKey(password));

        if (profile == Des3)
        {
            if (iterations.HasValue)
                throw new ArgumentException("Triple DES string-to-key parameters must be empty.", nameof(iterations));

            var passwordSize = Encoding.UTF8.GetByteCount(password);
            var combined = new byte[checked(passwordSize + salt.Length)];

            try
            {
                Encoding.UTF8.GetBytes(password, combined);
                salt.CopyTo(combined.AsSpan(passwordSize));

                var seed = RandomToKey(type, NFold(combined, profile.SeedSize));
                try
                {
                    return new EncryptionKey(type, DeriveKey(type, seed, "kerberos"u8));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(seed);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(combined);
            }
        }

        if (IsSha2(profile))
            return new EncryptionKey(type, Sha2StringToKeyIter(profile, password, Sha2Salt(profile.Name, salt), iterations ?? (uint)profile.DefaultIterations));

        var initial = DerivePbkdf2(profile, password, salt, iterations ?? (uint)profile.DefaultIterations);
        try
        {
            return new EncryptionKey(type, DeriveKey(type, initial, "kerberos"u8));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(initial);
        }
    }

    private static byte[] DerivePbkdf2(string password, ReadOnlySpan<byte> salt, int iterations, HashAlgorithmName hash, int keySize) => Rfc2898DeriveBytes.Pbkdf2(password.AsSpan(), salt, iterations, hash, keySize);

    private static byte[] DerivePbkdf2(IEncryptionType profile, string password, ReadOnlySpan<byte> salt, int iterations, int keySize)
    {
        var createHash = profile.GetHashFunc();
        using var inner = createHash();
        using var outer = createHash();
        var passwordBytes = Encoding.UTF8.GetBytes(password);

        try
        {
            using var hmac = new ProfileHmac(profile, inner, outer, passwordBytes, checked(salt.Length + sizeof(uint)));
            var digestSize = hmac.DigestSize;
            var result = new byte[keySize];
            var digest = new byte[digestSize];
            var block = new byte[digestSize];

            try
            {
                var offset = 0;
                for (uint counter = 1; offset < result.Length; counter++)
                {
                    salt.CopyTo(hmac.Input);
                    BinaryPrimitives.WriteUInt32BigEndian(hmac.Input[salt.Length..], counter);
                    hmac.Compute(salt.Length + sizeof(uint), digest);
                    digest.CopyTo(block, 0);
                    for (var round = 1; round < iterations; round++)
                    {
                        digest.CopyTo(hmac.Input);
                        hmac.Compute(digestSize, digest);
                        for (var i = 0; i < digestSize; i++)
                            block[i] ^= digest[i];
                    }

                    var count = Math.Min(digestSize, result.Length - offset);
                    block.AsSpan(0, count).CopyTo(result.AsSpan(offset));
                    offset += count;
                }

                return result;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(result);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(digest);
                CryptographicOperations.ZeroMemory(block);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    private static void ValidatePaddingInput(ReadOnlySpan<byte> data, int blockSize)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(blockSize);
        if (data.IsEmpty)
            throw new ArgumentException("Data cannot be empty.", nameof(data));
    }

    private static byte[] NFoldCore(ReadOnlySpan<byte> input, long outputBits)
    {
        var outputLength = (int)(outputBits / 8);
        if (outputLength == 0)
            return [];

        var inputBits = input.Length * 8L;
        var gcd = inputBits;
        var divisor = outputBits;
        while (divisor != 0)
            (gcd, divisor) = (divisor, gcd % divisor);

        // Go sums LCM(inputBits, outputBits) / outputBits chunks of outputLength bytes.
        var chunkCount = inputBits / gcd;
        var output = new byte[outputLength];
        for (long chunk = 0; chunk < chunkCount; chunk++)
        {
            var position = (chunk + 1) * outputLength;
            var carry = 0;
            for (var index = outputLength - 1; index >= 0; index--)
            {
                // Read a byte directly from the concatenated right rotations.
                var (rotation, byteInRotation) = Math.DivRem(--position, input.Length);
                var sourceBit = (byteInRotation * 8 - 13 * rotation) % inputBits;
                if (sourceBit < 0)
                    sourceBit += inputBits;

                var source = (int)(sourceBit / 8);
                var shift = (int)(sourceBit % 8);
                var value = input[source] << shift;
                if (shift != 0)
                    value |= input[(source + 1) % input.Length] >> (8 - shift);

                var sum = output[index] + (byte)value + carry;
                output[index] = (byte)sum;
                carry = sum >> 8;
            }

            for (var index = outputLength - 1; carry != 0 && index >= 0; index--)
            {
                var sum = output[index] + carry;
                output[index] = (byte)sum;
                carry = sum >> 8;
            }
        }

        return output;
    }

    private static byte[] HashChecksum(IEncryptionType profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        var createHash = profile.GetHashFunc();
        using var inner = createHash();
        using var outer = createHash();
        using var hmac = new ProfileHmac(profile, inner, outer, key, data.Length);
        data.CopyTo(hmac.Input);

        var digest = new byte[hmac.DigestSize];
        try
        {
            hmac.Compute(data.Length, digest);
            return digest[..BytesFromBits(profile.IntegrityBits)];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    private static bool VerifyIntegrityTag(IEncryptionType profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> data, uint usage, ReadOnlySpan<byte> iv)
    {
        try
        {
            return CryptographicOperations.FixedTimeEquals(tag, GetIntegrityHash(profile, key, iv, data, usage));
        }
        catch (Exception error) when (error is KerberosException or CryptographicException)
        {
            return false;
        }
    }

    private static (byte[] NextIv, byte[] Ciphertext) EncryptBlockCipher(EncryptionProfile profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext)
    {
        if (profile == Des3)
        {
            var encrypted = TransformDes(key, plaintext, true);
            return (encrypted[^DesIv.Length..], encrypted);
        }

        var ciphertext = EncryptAesCts(key, plaintext);
        var blockSize = AesIv.Length;
        var offset = plaintext.Length <= blockSize ? 0 : ((plaintext.Length - 1) / blockSize - 1) * blockSize;
        return (ciphertext.AsSpan(offset, blockSize).ToArray(), ciphertext);
    }

    private static byte[] EncryptAesCts(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext)
    {
        var padded = checked((plaintext.Length + 15) / 16 * 16);
        var input = new byte[padded];
        byte[] encrypted;

        try
        {
            plaintext.CopyTo(input);

            using var aes = Aes.Create();
            aes.SetKey(key);
            encrypted = aes.EncryptCbc(input, AesIv, PaddingMode.None);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }

        if (encrypted.Length == 16)
            return encrypted;

        var last = encrypted.Length - 16;
        var previous = last - 16;
        Span<byte> tail = stackalloc byte[16];
        encrypted.AsSpan(last).CopyTo(tail);
        encrypted.AsSpan(previous, 16).CopyTo(encrypted.AsSpan(last));
        tail.CopyTo(encrypted.AsSpan(previous));
        return encrypted.AsSpan(0, plaintext.Length).ToArray();
    }

    private static byte[] DecryptAesCts(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext)
    {
        using var aes = Aes.Create();
        aes.SetKey(key);
        if (ciphertext.Length == 16)
            return aes.DecryptCbc(ciphertext, AesIv, PaddingMode.None);

        var tailLength = (ciphertext.Length - 1) % 16 + 1;
        var offset = ciphertext.Length - tailLength - 16;
        var cbc = new byte[offset + 32];
        ciphertext[..offset].CopyTo(cbc);

        var last = ciphertext.Slice(offset, 16);
        var penultimate = cbc.AsSpan(offset, 16);
        aes.DecryptEcb(last, penultimate, PaddingMode.None);
        ciphertext[(offset + 16)..].CopyTo(penultimate);
        last.CopyTo(cbc.AsSpan(offset + 16));

        var padded = aes.DecryptCbc(cbc, AesIv, PaddingMode.None);
        var result = padded.AsSpan(0, ciphertext.Length).ToArray();
        CryptographicOperations.ZeroMemory(padded);
        return result;
    }

    private static byte[] TransformDes(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input, bool encrypt)
    {
        if (DesCompatibility.IsRepeated(key))
            return DesCompatibility.TransformRepeated(key, input, encrypt);

        using var des = TripleDES.Create();
        des.SetKey(key);
        return encrypt ? des.EncryptCbc(input, DesIv, PaddingMode.None) : des.DecryptCbc(input, DesIv, PaddingMode.None);
    }

    private static byte[] Usage(uint usage, byte purpose)
    {
        var result = new byte[5];
        BinaryPrimitives.WriteUInt32BigEndian(result, usage);
        result[4] = purpose;
        return result;
    }

    private static byte[] Rc4Usage(uint usage)
    {
        usage = usage switch { 3 or 9 => 8, 23 => 13, _ => usage };
        if (usage >= 1u << 28)
            ThrowUsageOutOfRange();

        var result = new byte[4];
        var index = 0;
        while (usage >= 128)
        {
            result[index++] = (byte)(usage | 0x80);
            usage >>= 7;
        }

        result[index] = (byte)usage;
        return result;

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowUsageOutOfRange() => throw new ArgumentOutOfRangeException(nameof(usage));
    }

    private static bool IsSha2(EncryptionProfile profile) => profile == Aes128Sha2 || profile == Aes256Sha2;

    private static byte OddParity(byte value) => (byte)((value & 0xFE) | ((BitOperations.PopCount((uint)(value & 0xFE)) + 1) & 1));

    private static void ValidateKey(EncryptionProfile profile, ReadOnlySpan<byte> key)
    {
        if (key.Length != profile.KeySize)
            ThrowInvalidKeySize(profile, key.Length);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidKeySize(EncryptionProfile profile, int keyLength)
            => throw new KerberosException(KerberosErrorCode.BadIntegrity, $"Encryption type {profile.Name} needs a {profile.KeySize}-byte key. Received {keyLength} bytes.");
    }

    private static int BytesFromBits(int bits)
    {
        if (bits <= 0 || bits % 8 != 0)
            ThrowInvalidBitLength();

        return bits / 8;

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidBitLength() => throw new ArgumentOutOfRangeException(nameof(bits), "The bit length must be a positive multiple of eight.");
    }

    private static void ValidateKeyType(IEncryptionType profile, EncryptionKey key)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (key.Type != profile.Type)
            ThrowKeyTypeMismatch();

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowKeyTypeMismatch() => throw new KerberosException(KerberosErrorCode.BadIntegrity, "The key and profile have different encryption types.");
    }

    private sealed class ProfileHmac : IDisposable
    {
        private readonly HashAlgorithm _inner;
        private readonly HashAlgorithm _outer;
        private readonly int _blockSize;
        private readonly byte[] _innerInput;
        private readonly byte[] _outerInput;

        public int DigestSize { get; }
        public Span<byte> Input => _innerInput.AsSpan(_blockSize);

        public ProfileHmac(IEncryptionType profile, HashAlgorithm inner, HashAlgorithm outer, ReadOnlySpan<byte> key, int inputSize)
        {
            _inner = inner;
            _outer = outer;
            _blockSize = profile.HmacBlockSize ?? inner switch
            {
                MD5 or SHA1 or SHA256 => 64,
                SHA384 or SHA512 => 128,
                SHA3_256 => 136,
                SHA3_384 => 104,
                SHA3_512 => 72,
                _ => throw new NotSupportedException("The profile must specify the HMAC block size for its hash."),
            };
            DigestSize = BytesFromBits(inner.HashSize);
            if (_blockSize < DigestSize)
                throw new CryptographicException("The HMAC block size cannot be smaller than its digest.");

            _innerInput = new byte[checked(_blockSize + Math.Max(inputSize, DigestSize))];
            _outerInput = new byte[checked(_blockSize + DigestSize)];

            var innerPad = _innerInput.AsSpan(0, _blockSize);
            try
            {
                if (key.Length > _blockSize)
                    ComputeHash(inner, key, innerPad[..DigestSize]);
                else
                    key.CopyTo(innerPad);

                for (var i = 0; i < _blockSize; i++)
                {
                    _outerInput[i] = (byte)(innerPad[i] ^ 0x5c);
                    innerPad[i] ^= 0x36;
                }
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        public void Compute(int inputSize, Span<byte> destination)
        {
            ComputeHash(_inner, _innerInput.AsSpan(0, _blockSize + inputSize), _outerInput.AsSpan(_blockSize));
            ComputeHash(_outer, _outerInput, destination);
        }

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(_innerInput);
            CryptographicOperations.ZeroMemory(_outerInput);
        }

        private static void ComputeHash(HashAlgorithm hash, ReadOnlySpan<byte> input, Span<byte> digest)
        {
            if (!hash.TryComputeHash(input, digest, out var written) || written != digest.Length)
                ThrowInvalidDigestSize();

            [DoesNotReturn]
            [MethodImpl(MethodImplOptions.NoInlining)]
            static void ThrowInvalidDigestSize() => throw new CryptographicException("The hash output size does not match the HMAC digest size.");
        }
    }
}
