using System.Security.Cryptography;

namespace Smb.Cryptography;

public static class SmbPreauthentication
{
    public const int HashSize = 64;

    public static byte[] CreateClientHash() => new byte[HashSize];

    public static byte[] CreateServerHash() => SHA512.HashData(ReadOnlySpan<byte>.Empty);

    /// <summary>Replaces the SHA-512 preauthentication hash with the hash of its current value and the next SMB message.</summary>
    public static void Update(Span<byte> hash, ReadOnlySpan<byte> message)
    {
        if (hash.Length != HashSize)
            throw new ArgumentException("The preauthentication hash must be 64 bytes.", nameof(hash));

        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        sha.AppendData(hash);
        sha.AppendData(message);
        sha.GetHashAndReset(hash);
    }
}
