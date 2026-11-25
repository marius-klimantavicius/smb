using System.Security.Cryptography;

namespace Smb.Cryptography;

public static class SmbKeyDerivation
{
    /// <summary>Derives a 128-bit key using SP 800-108 counter mode with HMAC-SHA256.</summary>
    public static byte[] DeriveKey(ReadOnlySpan<byte> sessionKey, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context)
    {
        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, sessionKey);
        mac.AppendData([0, 0, 0, 1]);
        mac.AppendData(label);
        mac.AppendData([0]);
        mac.AppendData(context);
        mac.AppendData([0, 0, 0, 128]);
        Span<byte> hash = stackalloc byte[32];
        mac.GetHashAndReset(hash);
        byte[] key = hash[..16].ToArray();
        CryptographicOperations.ZeroMemory(hash);
        return key;
    }

    public static byte[] DeriveSigningKey(ReadOnlySpan<byte> sessionKey) =>
        DeriveKey(sessionKey, "SMB2AESCMAC\0"u8, "SmbSign\0"u8);

    public static byte[] DeriveServerEncryptionKey(ReadOnlySpan<byte> sessionKey) =>
        DeriveKey(sessionKey, "SMB2AESCCM\0"u8, "ServerOut\0"u8);

    public static byte[] DeriveServerDecryptionKey(ReadOnlySpan<byte> sessionKey) =>
        DeriveKey(sessionKey, "SMB2AESCCM\0"u8, "ServerIn \0"u8);

    public static byte[] DeriveClientEncryptionKey(ReadOnlySpan<byte> sessionKey) =>
        DeriveServerDecryptionKey(sessionKey);

    public static byte[] DeriveClientDecryptionKey(ReadOnlySpan<byte> sessionKey) =>
        DeriveServerEncryptionKey(sessionKey);

    public static byte[] DeriveSmb311SigningKey(ReadOnlySpan<byte> sessionKey, ReadOnlySpan<byte> preauthenticationHash) =>
        DeriveKey(sessionKey, "SMBSigningKey\0"u8, preauthenticationHash);

    public static byte[] DeriveSmb311ClientEncryptionKey(ReadOnlySpan<byte> sessionKey, ReadOnlySpan<byte> preauthenticationHash) =>
        DeriveKey(sessionKey, "SMBC2SCipherKey\0"u8, preauthenticationHash);

    public static byte[] DeriveSmb311ClientDecryptionKey(ReadOnlySpan<byte> sessionKey, ReadOnlySpan<byte> preauthenticationHash) =>
        DeriveKey(sessionKey, "SMBS2CCipherKey\0"u8, preauthenticationHash);
}
