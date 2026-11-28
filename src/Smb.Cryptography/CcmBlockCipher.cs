using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Smb.Cryptography;

// The BCL provider may be absent or unable to process empty messages. This path
// also supports caller-supplied block ciphers and the pinned client's AAD encoding.
internal sealed class CcmBlockCipher : IDisposable
{
    private const int BlockSize = 16;

    private readonly ICryptoTransform _encryptor;
    private readonly byte[] _block = new byte[BlockSize];
    private readonly byte[] _state = new byte[BlockSize];

    public CcmBlockCipher(ICryptoTransform encryptor)
    {
        _encryptor = encryptor;
    }

    public void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        Span<byte> computed = stackalloc byte[BlockSize];
        ComputeTag(nonce, plaintext, computed[..tag.Length], associatedData);
        Crypt(nonce, plaintext, ciphertext);
        computed[..tag.Length].CopyTo(tag);
        CryptographicOperations.ZeroMemory(computed);
    }

    public void Decrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        Span<byte> computed = stackalloc byte[BlockSize];
        try
        {
            Crypt(nonce, ciphertext, plaintext);
            ComputeTag(nonce, plaintext, computed[..tag.Length], associatedData);
            if (!CryptographicOperations.FixedTimeEquals(computed[..tag.Length], tag))
                ThrowTagMismatch();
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

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowTagMismatch() => throw new AuthenticationTagMismatchException();
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_block);
        CryptographicOperations.ZeroMemory(_state);
        _encryptor.Dispose();
    }

    private void ComputeTag(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        var lengthOffset = 1 + nonce.Length;
        var counterFlags = BlockSize - lengthOffset - 1;
        _block[0] = (byte)(counterFlags | ((tag.Length - 2) << 2) | (associatedData.IsEmpty ? 0 : 0x40));
        nonce.CopyTo(_block.AsSpan(1));
        WriteBigEndian(_block.AsSpan(lengthOffset), (uint)plaintext.Length);
        _encryptor.TransformBlock(_block, 0, BlockSize, _state, 0);

        if (!associatedData.IsEmpty)
            AppendAssociatedData(associatedData);

        AppendMac(plaintext);

        _state.AsSpan(0, tag.Length).CopyTo(tag);
        _block[0] = (byte)counterFlags;
        nonce.CopyTo(_block.AsSpan(1));
        _block.AsSpan(lengthOffset).Clear();
        _encryptor.TransformBlock(_block, 0, BlockSize, _state, 0);
        Xor(tag, _state);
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

        _state.CopyTo(_block, 0);
        Xor(_block.AsSpan(0, prefix.Length), prefix);

        var first = Math.Min(data.Length, BlockSize - prefix.Length);
        Xor(_block.AsSpan(prefix.Length, first), data);
        _encryptor.TransformBlock(_block, 0, BlockSize, _state, 0);
        AppendMac(data[first..]);
    }

    private void AppendMac(ReadOnlySpan<byte> data)
    {
        while (!data.IsEmpty)
        {
            _state.CopyTo(_block, 0);

            var count = Math.Min(BlockSize, data.Length);
            Xor(_block.AsSpan(0, count), data);
            _encryptor.TransformBlock(_block, 0, BlockSize, _state, 0);
            data = data[count..];
        }
    }

    private void Crypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> input, Span<byte> output)
    {
        var counterOffset = 1 + nonce.Length;
        _block[0] = (byte)(BlockSize - counterOffset - 1);
        nonce.CopyTo(_block.AsSpan(1));
        for (uint counter = 1; !input.IsEmpty; counter++)
        {
            WriteBigEndian(_block.AsSpan(counterOffset), counter);
            _encryptor.TransformBlock(_block, 0, BlockSize, _state, 0);

            var count = Math.Min(BlockSize, input.Length);
            for (var i = 0; i < count; i++)
                output[i] = (byte)(input[i] ^ _state[i]);

            input = input[count..];
            output = output[count..];
        }
    }

    private static void WriteBigEndian(Span<byte> destination, uint value)
    {
        for (var i = destination.Length - 1; i >= 0; i--)
        {
            destination[i] = (byte)value;
            value >>= 8;
        }
    }

    private static void Xor(Span<byte> target, ReadOnlySpan<byte> source)
    {
        for (var i = 0; i < target.Length; i++)
            target[i] ^= source[i];
    }
}
