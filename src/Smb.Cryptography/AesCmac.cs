using System.Security.Cryptography;

namespace Smb.Cryptography;

public static class AesCmac
{
    public const int TagSize = 16;

    /// <summary>Creates an incremental CMAC using an AES-128, AES-192 or AES-256 key.</summary>
    public static Cmac Create(ReadOnlySpan<byte> key) => Create(key, useBulk: false);

    public static void HashData(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, Span<byte> tag)
    {
        if (tag.Length < TagSize)
            throw new ArgumentException("The tag destination must hold at least 16 bytes.", nameof(tag));

        using var cmac = Create(key);
        cmac.AppendData(message);
        cmac.GetCurrentHash(tag);
    }

    internal static Cmac Create(ReadOnlySpan<byte> key, bool useBulk)
    {
        using var aes = Aes.Create();
        aes.SetKey(key);
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;

        var encryptor = aes.CreateEncryptor();
        ICryptoTransform? bulkEncryptor = null;
        if (useBulk)
        {
            try
            {
                aes.Mode = CipherMode.CBC;
                aes.IV = new byte[TagSize];
                bulkEncryptor = aes.CreateEncryptor();
            }
            catch
            {
                encryptor.Dispose();
                throw;
            }
        }

        return new Cmac(encryptor, bulkEncryptor, useBulk ? key : default);
    }
}
