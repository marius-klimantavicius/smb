using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;

namespace Smb.Cryptography;

/// <summary>Incremental CMAC for a 64-bit or 128-bit block cipher.</summary>
/// <remarks>Instances maintain digest state and are not thread-safe.</remarks>
public sealed class Cmac : IDisposable
{
    // A 4 KiB transfer plus the SMB header, command fields and alignment.
    private const int ShortSigningMessageSize = 4096 + 256;
    private readonly ICryptoTransform _encryptor;
    private readonly ICryptoTransform? _bulkEncryptor;
    private readonly byte[] _fullBlockKey;
    private readonly byte[] _partialBlockKey;
    private byte[] _state;
    private byte[] _scratch;
    private readonly byte[] _digest;
    private readonly Aes128Cmac? _shortMessages;
    private int _position;
    private bool _disposed;

    /// <summary>Gets the 16-byte block size reported by the pinned go-smb2 CMAC API.</summary>
    public int BlockSize => 16;

    /// <summary>Gets the tag length in bytes, equal to the underlying cipher block size.</summary>
    public int TagSize => _digest.Length;

    /// <summary>Initializes CMAC and takes ownership of the supplied encryption transform.</summary>
    /// <param name="encryptor">A stateless, unpadded single-block encryptor, such as ECB.</param>
    public Cmac(ICryptoTransform encryptor) : this(encryptor, null)
    {
    }

    internal Cmac(ICryptoTransform encryptor, ICryptoTransform? bulkEncryptor, ReadOnlySpan<byte> signingKey = default)
    {
        ArgumentNullException.ThrowIfNull(encryptor);

        var size = encryptor.InputBlockSize;
        if (size is not (8 or 16) || encryptor.OutputBlockSize != size)
            throw new ArgumentException("CMAC requires an 8-byte or 16-byte block cipher.", nameof(encryptor));

        _encryptor = encryptor;
        _bulkEncryptor = bulkEncryptor;
        _fullBlockKey = new byte[size];
        _partialBlockKey = new byte[size];
        _state = new byte[size];
        _scratch = new byte[size];
        _digest = new byte[size];

        try
        {
            encryptor.TransformBlock(_state, 0, size, _fullBlockKey, 0);
            DoubleBlock(_fullBlockKey);
            _fullBlockKey.CopyTo(_partialBlockKey, 0);
            DoubleBlock(_partialBlockKey);
            if (signingKey.Length == 16 && Aes128Cmac.IsSupported)
                _shortMessages = new Aes128Cmac(signingKey);
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public void AppendData(ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var blockSize = _state.Length;
        while (!data.IsEmpty)
        {
            // The last complete block stays unencrypted until more data arrives.
            if (_position == blockSize)
            {
                _encryptor.TransformBlock(_state, 0, blockSize, _scratch, 0);
                (_state, _scratch) = (_scratch, _state);
                _position = 0;
            }

            var count = Math.Min(data.Length, blockSize - _position);
            Xor(_state.AsSpan(_position, count), data[..count]);
            _position += count;
            data = data[count..];
        }
    }

    /// <summary>Writes the current tag while preserving the state for subsequent appends.</summary>
    public void GetCurrentHash(Span<byte> tag)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (tag.Length < TagSize)
            ThrowTagDestinationTooSmall();

        var blockSize = _state.Length;
        var complete = _position == blockSize;
        _state.CopyTo(_scratch, 0);
        Xor(_scratch, complete ? _fullBlockKey : _partialBlockKey);
        if (!complete)
            _scratch[_position] ^= 0x80;

        _encryptor.TransformBlock(_scratch, 0, blockSize, _digest, 0);
        _digest.CopyTo(tag);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowTagDestinationTooSmall() => throw new ArgumentException("The destination is smaller than the CMAC tag.", nameof(tag));
    }

    public void Reset()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        CryptographicOperations.ZeroMemory(_state);
        _position = 0;
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        CryptographicOperations.ZeroMemory(_fullBlockKey);
        CryptographicOperations.ZeroMemory(_partialBlockKey);
        CryptographicOperations.ZeroMemory(_state);
        CryptographicOperations.ZeroMemory(_scratch);
        CryptographicOperations.ZeroMemory(_digest);
        _shortMessages?.Dispose();
        _encryptor.Dispose();
        _bulkEncryptor?.Dispose();
    }

    internal void HashMessage(ReadOnlySpan<byte> message, Span<byte> tag)
    {
        if (_shortMessages is not null && message.Length <= ShortSigningMessageSize)
        {
            _shortMessages.HashMessage(message, tag, _fullBlockKey, _partialBlockKey);
            return;
        }

        if (_bulkEncryptor is not null && message.Length >= 128)
        {
            HashBulk(_bulkEncryptor, message, tag);
            return;
        }

        try
        {
            AppendData(message);
            GetCurrentHash(tag);
        }
        finally
        {
            Reset();
        }
    }

    private void HashBulk(ICryptoTransform transform, ReadOnlySpan<byte> message, Span<byte> tag)
    {
        const int blockSize = AesCmac.TagSize;
        const int chunkSize = 8192;

        var capacity = (Math.Min(message.Length, chunkSize) + blockSize - 1) & -blockSize;
        var buffer = ArrayPool<byte>.Shared.Rent(capacity);

        try
        {
            // Encrypt in CBC mode with a zero IV and use only the final ciphertext block.
            while (message.Length > capacity)
            {
                message[..capacity].CopyTo(buffer);
                transform.TransformBlock(buffer, 0, capacity, buffer, 0);
                message = message[capacity..];
            }

            var length = (message.Length + blockSize - 1) & -blockSize;
            message.CopyTo(buffer);

            var final = buffer.AsSpan(length - blockSize, blockSize);
            var complete = message.Length == length;
            if (!complete)
            {
                var padding = buffer.AsSpan(message.Length, length - message.Length);
                padding.Clear();
                padding[0] = 0x80;
            }

            Xor(final, complete ? _fullBlockKey : _partialBlockKey);
            transform.TransformBlock(buffer, 0, length, buffer, 0);
            final.CopyTo(tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer.AsSpan(0, capacity));
            ArrayPool<byte>.Shared.Return(buffer);

            // Completing a reusable CBC transform resets its chaining to the original IV.
            transform.TransformFinalBlock([], 0, 0);
        }
    }

    private static void Xor(Span<byte> target, ReadOnlySpan<byte> source)
    {
        if (target.Length == 16)
        {
            (Vector128.Create<byte>(target) ^ Vector128.Create(source)).CopyTo(target);
        }
        else
        {
            for (var i = 0; i < target.Length; i++)
                target[i] ^= source[i];
        }
    }

    private static void DoubleBlock(Span<byte> block)
    {
        var carry = 0;
        for (var i = block.Length - 1; i >= 0; i--)
        {
            int value = block[i];
            block[i] = (byte)((value << 1) | carry);
            carry = value >> 7;
        }

        block[^1] ^= (byte)((block.Length == 16 ? 0x87 : 0x1b) & -carry);
    }
}
