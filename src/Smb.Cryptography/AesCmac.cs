using System.Security.Cryptography;

namespace Smb.Cryptography;

public static class AesCmac
{
    public const int TagSize = 16;

    public static void HashData(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, Span<byte> tag)
    {
        if (tag.Length < TagSize)
            throw new ArgumentException("The tag destination must hold at least 16 bytes.", nameof(tag));

        using var aes = Aes.Create();
        byte[] keyBytes = key.ToArray();
        try
        {
            aes.Key = keyBytes;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }

        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using var encryptor = aes.CreateEncryptor();

        // TransformBlock reuses a single AES key schedule for all message blocks.
        byte[] state = new byte[TagSize];
        byte[] block = new byte[TagSize];
        Span<byte> subkey = stackalloc byte[TagSize];
        try
        {
            encryptor.TransformBlock(block, 0, TagSize, state, 0);
            DoubleBlock(state);
            if (message.IsEmpty || message.Length % TagSize != 0)
                DoubleBlock(state);

            state.CopyTo(subkey);
            state.AsSpan().Clear();
            while (message.Length > TagSize)
            {
                for (int i = 0; i < TagSize; i++)
                    block[i] = (byte)(state[i] ^ message[i]);

                encryptor.TransformBlock(block, 0, TagSize, state, 0);
                message = message[TagSize..];
            }

            for (int i = 0; i < TagSize; i++)
                block[i] = (byte)(state[i] ^ subkey[i]);

            for (int i = 0; i < message.Length; i++)
                block[i] ^= message[i];

            if (message.Length < TagSize)
                block[message.Length] ^= 0x80;

            encryptor.TransformBlock(block, 0, TagSize, state, 0);
            state.CopyTo(tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(subkey);
            CryptographicOperations.ZeroMemory(state);
            CryptographicOperations.ZeroMemory(block);
        }
    }

    private static void DoubleBlock(Span<byte> block)
    {
        int carry = 0;
        for (int i = TagSize - 1; i >= 0; i--)
        {
            int value = block[i];
            block[i] = (byte)((value << 1) | carry);
            carry = value >> 7;
        }
        block[^1] ^= (byte)(0x87 & -carry);
    }
}
