using System.Security.Cryptography;

namespace Smb.Kerberos;

/// <summary>Kerberos encryption profile operations for standalone cryptography.</summary>
/// <remarks>Implementations return caller-owned output buffers. Key and integrity lengths in bits are whole bytes.</remarks>
public interface IEncryptionType
{
    EncryptionType Type { get; }
    int ChecksumType { get; }
    int KeySize { get; }
    int KeySeedBits { get; }
    string DefaultParameters { get; }
    int IntegrityBits { get; }
    int MessageBlockSize { get; }
    int CipherBlockBits { get; }
    int ConfounderSize { get; }
    HashAlgorithmName Hash { get; }

    /// <summary>Gets the byte count used by <see cref="EncryptionKey.Generate(IEncryptionType)"/>.</summary>
    /// <remarks>Defaults to <see cref="KeySize"/>, the byte count of a protocol key.</remarks>
    int ReportedKeySize => KeySize;

    /// <summary>Gets the HMAC block size in bytes for a factory that returns a custom hash algorithm.</summary>
    /// <remarks>The default lets the common checksum helpers infer the block size from the standard hash type.</remarks>
    int? HmacBlockSize => null;

    /// <summary>Derives a key using the supplied profile-specific parameters or the default when omitted.</summary>
    byte[] StringToKey(string password, string salt, string? parameters = null);
    byte[] RandomToKey(ReadOnlySpan<byte> seed);
    byte[] DeriveKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label);
    byte[] DeriveRandom(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label);

    /// <summary>Encrypts raw data and returns the next IV, or an empty array when there is no IV.</summary>
    (byte[] NextIv, byte[] Ciphertext) EncryptData(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data);

    /// <summary>Encrypts a message with integrity protection and returns the next IV, if any.</summary>
    (byte[] NextIv, byte[] Ciphertext) EncryptMessage(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, uint usage);

    byte[] DecryptData(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data);

    /// <summary>Verifies integrity before returning the message plaintext.</summary>
    byte[] DecryptMessage(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, uint usage);

    /// <summary>Checks the message integrity tag using the base key and usage.</summary>
    /// <param name="key">The protocol base key.</param>
    /// <param name="ciphertext">The complete encrypted message including its integrity tag.</param>
    /// <param name="plaintext">The decrypted bytes, including the confounder and any padding, for profiles that authenticate plaintext.</param>
    /// <param name="usage">The Kerberos key usage.</param>
    bool VerifyIntegrity(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> plaintext, uint usage);

    byte[] GetChecksumHash(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, uint usage);
    bool VerifyChecksum(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> checksum, uint usage);

    /// <summary>Derives a key using raw salt bytes and the supplied profile-specific parameters or the default when omitted.</summary>
    /// <remarks>Profiles that support this operation accept the salt without text decoding. RC4-HMAC ignores the salt.</remarks>
    /// <exception cref="NotSupportedException">The profile has not implemented byte-salt derivation.</exception>
    byte[] StringToKeyWithSaltBytes(string password, ReadOnlySpan<byte> salt, string? parameters = null)
        => throw new NotSupportedException("This encryption profile does not support byte salts.");

    /// <summary>Gets a factory for the profile's unkeyed streaming hash.</summary>
    /// <remarks>
    /// Each invocation of the factory returns an independent hash that the caller disposes.
    /// The default implementation uses <see cref="Hash"/>. Custom profiles can supply their own factory.
    /// </remarks>
    /// <exception cref="NotSupportedException">The default implementation has no factory for <see cref="Hash"/>.</exception>
    Func<HashAlgorithm> GetHashFunc() => CreateHashFactory(Hash);

    internal static Func<HashAlgorithm> CreateHashFactory(HashAlgorithmName hash) => hash.Name switch
    {
        "MD5" => MD5.Create,
        "SHA1" => SHA1.Create,
        "SHA256" => SHA256.Create,
        "SHA384" => SHA384.Create,
        "SHA512" => SHA512.Create,
        "SHA3-256" => SHA3_256.Create,
        "SHA3-384" => SHA3_384.Create,
        "SHA3-512" => SHA3_512.Create,
        _ => throw new NotSupportedException($"No streaming hash factory is available for '{hash.Name}'."),
    };
}
