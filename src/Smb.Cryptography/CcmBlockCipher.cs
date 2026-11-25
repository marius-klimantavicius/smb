using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Smb.Cryptography;

// The BCL provider may be absent or unable to process empty messages. This path
// also supports caller-supplied block ciphers and the pinned client's AAD encoding.
internal sealed class CcmBlockCipher(ICryptoTransform encryptor) : IDisposable
{
    private const int BlockSize = 16;
    private readonly byte[] block = new byte[BlockSize];
    private readonly byte[] state = new byte[BlockSize];

    public void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext,
        Span<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        Span<byte> computed = stackalloc byte[BlockSize];
        ComputeTag(nonce, plaintext, computed[..tag.Length], associatedData);
        Crypt(nonce, plaintext, ciphertext);
        computed[..tag.Length].CopyTo(tag);
        CryptographicOperations.ZeroMemory(computed);
    }

    public void Decrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        Span<byte> computed = stackalloc byte[BlockSize];
        try
        {
            Crypt(nonce, ciphertext, plaintext);
            ComputeTag(nonce, plaintext, computed[..tag.Length], associatedData);
            if (!CryptographicOperations.FixedTimeEquals(computed[..tag.Length], tag))
                throw new AuthenticationTagMismatchException();
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(computed);
        }
    }

    private void ComputeTag(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> tag,
        ReadOnlySpan<byte> associatedData)
    {
        int lengthOffset = 1 + nonce.Length;
        int counterFlags = BlockSize - lengthOffset - 1;
        block[0] = (byte)(counterFlags | ((tag.Length - 2) << 2) | (associatedData.IsEmpty ? 0 : 0x40));
        nonce.CopyTo(block.AsSpan(1));
        WriteBigEndian(block.AsSpan(lengthOffset), (uint)plaintext.Length);
        encryptor.TransformBlock(block, 0, BlockSize, state, 0);

        if (!associatedData.IsEmpty)
            AppendAssociatedData(associatedData);
        AppendMac(plaintext);

        state.AsSpan(0, tag.Length).CopyTo(tag);
        block[0] = (byte)counterFlags;
        nonce.CopyTo(block.AsSpan(1));
        block.AsSpan(lengthOffset).Clear();
        encryptor.TransformBlock(block, 0, BlockSize, state, 0);
        Xor(tag, state);
    }

    private void AppendAssociatedData(ReadOnlySpan<byte> data)
    {
        Span<byte> prefix = stackalloc byte[6];
        if (data.Length < Ccm.CompatibilityAadThreshold)
        {
            prefix = prefix[..2];
            BinaryPrimitives.WriteUInt16BigEndian(prefix, (ushort)data.Length);
        }
        else
        {
            BinaryPrimitives.WriteUInt16BigEndian(prefix, 0xfffe);
            BinaryPrimitives.WriteUInt32BigEndian(prefix[2..], (uint)data.Length);
        }

        state.CopyTo(block, 0);
        Xor(block.AsSpan(0, prefix.Length), prefix);
        int first = Math.Min(data.Length, BlockSize - prefix.Length);
        Xor(block.AsSpan(prefix.Length, first), data);
        encryptor.TransformBlock(block, 0, BlockSize, state, 0);
        AppendMac(data[first..]);
    }

    private void AppendMac(ReadOnlySpan<byte> data)
    {
        while (!data.IsEmpty)
        {
            state.CopyTo(block, 0);
            int count = Math.Min(BlockSize, data.Length);
            Xor(block.AsSpan(0, count), data);
            encryptor.TransformBlock(block, 0, BlockSize, state, 0);
            data = data[count..];
        }
    }

    private void Crypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> input, Span<byte> output)
    {
        int counterOffset = 1 + nonce.Length;
        block[0] = (byte)(BlockSize - counterOffset - 1);
        nonce.CopyTo(block.AsSpan(1));
        for (uint counter = 1; !input.IsEmpty; counter++)
        {
            WriteBigEndian(block.AsSpan(counterOffset), counter);
            encryptor.TransformBlock(block, 0, BlockSize, state, 0);
            int count = Math.Min(BlockSize, input.Length);
            for (int i = 0; i < count; i++)
                output[i] = (byte)(input[i] ^ state[i]);

            input = input[count..];
            output = output[count..];
        }
    }

    private static void WriteBigEndian(Span<byte> destination, uint value)
    {
        for (int i = destination.Length - 1; i >= 0; i--)
        {
            destination[i] = (byte)value;
            value >>= 8;
        }
    }

    private static void Xor(Span<byte> target, ReadOnlySpan<byte> source)
    {
        for (int i = 0; i < target.Length; i++)
            target[i] ^= source[i];
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(block);
        CryptographicOperations.ZeroMemory(state);
        encryptor.Dispose();
    }
}
