using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Smb.Cryptography;

// .NET's OpenSSL CCM implementation cannot seal an empty plaintext. This
// implementation also supports platforms that lack the BCL CCM provider.
internal static class AesCcmFallback
{
    private const int BlockSize = 16;

    public static void Encrypt(byte[] key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        using var aes = CreateAes(key);
        using var encryptor = aes.CreateEncryptor();
        ComputeTag(encryptor, nonce, plaintext, tag, associatedData);
        Crypt(encryptor, nonce, plaintext, ciphertext);
    }

    public static void Decrypt(byte[] key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        using var aes = CreateAes(key);
        using var encryptor = aes.CreateEncryptor();
        Crypt(encryptor, nonce, ciphertext, plaintext);
        Span<byte> computed = stackalloc byte[BlockSize];
        ComputeTag(encryptor, nonce, plaintext, computed, associatedData);
        if (!CryptographicOperations.FixedTimeEquals(computed, tag))
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new AuthenticationTagMismatchException();
        }
    }

    private static Aes CreateAes(byte[] key)
    {
        var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        return aes;
    }

    private static void ComputeTag(ICryptoTransform encryptor, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext, Span<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        // SMB's 11-byte nonce leaves four bytes for the length and counter.
        byte[] block = new byte[BlockSize];
        byte[] state = new byte[BlockSize];
        byte[] mask = new byte[BlockSize];
        try
        {
            block[0] = 0x7b; // AAD present, 16-byte tag, and four-byte length.
            nonce.CopyTo(block.AsSpan(1));
            BinaryPrimitives.WriteUInt32BigEndian(block.AsSpan(12), (uint)plaintext.Length);
            encryptor.TransformBlock(block, 0, BlockSize, state, 0);

            // SMB authenticates exactly 32 header bytes, prefixed by a two-byte length.
            Span<byte> encoded = stackalloc byte[34];
            BinaryPrimitives.WriteUInt16BigEndian(encoded, (ushort)associatedData.Length);
            associatedData.CopyTo(encoded[2..]);
            AppendMac(encryptor, state, block, encoded);
            AppendMac(encryptor, state, block, plaintext);

            Array.Clear(block);
            block[0] = 3;
            nonce.CopyTo(block.AsSpan(1));
            encryptor.TransformBlock(block, 0, BlockSize, mask, 0);
            for (int i = 0; i < BlockSize; i++)
                tag[i] = (byte)(state[i] ^ mask[i]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(block);
            CryptographicOperations.ZeroMemory(state);
            CryptographicOperations.ZeroMemory(mask);
        }
    }

    private static void AppendMac(ICryptoTransform encryptor, byte[] state, byte[] block, ReadOnlySpan<byte> data)
    {
        while (!data.IsEmpty)
        {
            state.CopyTo(block, 0);
            int size = Math.Min(BlockSize, data.Length);
            for (int i = 0; i < size; i++)
                block[i] ^= data[i];

            encryptor.TransformBlock(block, 0, BlockSize, state, 0);
            data = data[size..];
        }
    }

    private static void Crypt(ICryptoTransform encryptor, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> input, Span<byte> output)
    {
        byte[] counter = new byte[BlockSize];
        byte[] stream = new byte[BlockSize];
        counter[0] = 3;
        nonce.CopyTo(counter.AsSpan(1));
        try
        {
            for (uint index = 1; !input.IsEmpty; index++)
            {
                BinaryPrimitives.WriteUInt32BigEndian(counter.AsSpan(12), index);
                encryptor.TransformBlock(counter, 0, BlockSize, stream, 0);
                int size = Math.Min(BlockSize, input.Length);
                for (int i = 0; i < size; i++)
                    output[i] = (byte)(input[i] ^ stream[i]);

                input = input[size..];
                output = output[size..];
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(stream);
        }
    }
}
