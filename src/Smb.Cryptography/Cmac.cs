using System.Buffers;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;

namespace Smb.Cryptography;

/// <summary>Incremental CMAC for a 64-bit or 128-bit block cipher.</summary>
/// <remarks>Instances maintain digest state and are not thread-safe.</remarks>
public sealed class Cmac : IDisposable
{
    // A 4 KiB transfer plus the SMB header, command fields and alignment.
    private const int ShortSigningMessageSize = 4096 + 256;
    private readonly ICryptoTransform encryptor;
    private readonly ICryptoTransform? bulkEncryptor;
    private readonly byte[] fullBlockKey;
    private readonly byte[] partialBlockKey;
    private byte[] state;
    private byte[] scratch;
    private readonly byte[] digest;
    private readonly Aes128Cmac? shortMessages;
    private int position;
    private bool disposed;

    /// <summary>Initializes CMAC and takes ownership of the supplied encryption transform.</summary>
    /// <param name="encryptor">A stateless, unpadded single-block encryptor, such as ECB.</param>
    public Cmac(ICryptoTransform encryptor) : this(encryptor, null)
    {
    }

    internal Cmac(ICryptoTransform encryptor, ICryptoTransform? bulkEncryptor, ReadOnlySpan<byte> signingKey = default)
    {
        ArgumentNullException.ThrowIfNull(encryptor);
        int size = encryptor.InputBlockSize;
        if (size is not (8 or 16) || encryptor.OutputBlockSize != size)
            throw new ArgumentException("CMAC requires an 8-byte or 16-byte block cipher.", nameof(encryptor));

        this.encryptor = encryptor;
        this.bulkEncryptor = bulkEncryptor;
        fullBlockKey = new byte[size];
        partialBlockKey = new byte[size];
        state = new byte[size];
        scratch = new byte[size];
        digest = new byte[size];
        try
        {
            encryptor.TransformBlock(state, 0, size, fullBlockKey, 0);
            DoubleBlock(fullBlockKey);
            fullBlockKey.CopyTo(partialBlockKey, 0);
            DoubleBlock(partialBlockKey);
            if (signingKey.Length == 16 && Aes128Cmac.IsSupported)
                shortMessages = new Aes128Cmac(signingKey);
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    /// <summary>Gets the 16-byte block size reported by the pinned go-smb2 CMAC API.</summary>
    public int BlockSize => 16;

    /// <summary>Gets the tag length in bytes, equal to the underlying cipher block size.</summary>
    public int TagSize => digest.Length;

    public void AppendData(ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        int blockSize = state.Length;
        while (!data.IsEmpty)
        {
            // The last complete block stays unencrypted until more data arrives.
            if (position == blockSize)
            {
                encryptor.TransformBlock(state, 0, blockSize, scratch, 0);
                (state, scratch) = (scratch, state);
                position = 0;
            }

            int count = Math.Min(data.Length, blockSize - position);
            Xor(state.AsSpan(position, count), data[..count]);
            position += count;
            data = data[count..];
        }
    }

    /// <summary>Writes the current tag while preserving the state for subsequent appends.</summary>
    public void GetCurrentHash(Span<byte> tag)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (tag.Length < TagSize)
            throw new ArgumentException("The destination is smaller than the CMAC tag.", nameof(tag));

        int blockSize = state.Length;
        bool complete = position == blockSize;
        state.CopyTo(scratch, 0);
        Xor(scratch, complete ? fullBlockKey : partialBlockKey);
        if (!complete)
            scratch[position] ^= 0x80;

        encryptor.TransformBlock(scratch, 0, blockSize, digest, 0);
        digest.CopyTo(tag);
    }

    public void Reset()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        CryptographicOperations.ZeroMemory(state);
        position = 0;
    }

    internal void HashMessage(ReadOnlySpan<byte> message, Span<byte> tag)
    {
        if (shortMessages is not null && message.Length <= ShortSigningMessageSize)
        {
            shortMessages.HashMessage(message, tag, fullBlockKey, partialBlockKey);
            return;
        }

        if (bulkEncryptor is not null && message.Length >= 128)
        {
            HashBulk(bulkEncryptor, message, tag);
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
        int capacity = (Math.Min(message.Length, chunkSize) + blockSize - 1) & -blockSize;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(capacity);
        try
        {
            // Encrypt in CBC mode with a zero IV and use only the final ciphertext block.
            while (message.Length > capacity)
            {
                message[..capacity].CopyTo(buffer);
                transform.TransformBlock(buffer, 0, capacity, buffer, 0);
                message = message[capacity..];
            }

            int length = (message.Length + blockSize - 1) & -blockSize;
            message.CopyTo(buffer);
            Span<byte> final = buffer.AsSpan(length - blockSize, blockSize);
            bool complete = message.Length == length;
            if (!complete)
            {
                Span<byte> padding = buffer.AsSpan(message.Length, length - message.Length);
                padding.Clear();
                padding[0] = 0x80;
            }
            Xor(final, complete ? fullBlockKey : partialBlockKey);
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

    public void Dispose()
    {
        if (disposed)
            return;

        disposed = true;
        CryptographicOperations.ZeroMemory(fullBlockKey);
        CryptographicOperations.ZeroMemory(partialBlockKey);
        CryptographicOperations.ZeroMemory(state);
        CryptographicOperations.ZeroMemory(scratch);
        CryptographicOperations.ZeroMemory(digest);
        shortMessages?.Dispose();
        encryptor.Dispose();
        bulkEncryptor?.Dispose();
    }

    private static void Xor(Span<byte> target, ReadOnlySpan<byte> source)
    {
        if (target.Length == 16)
            (Vector128.Create<byte>(target) ^ Vector128.Create(source)).CopyTo(target);
        else
        {
            for (int i = 0; i < target.Length; i++)
                target[i] ^= source[i];
        }
    }

    private static void DoubleBlock(Span<byte> block)
    {
        int carry = 0;
        for (int i = block.Length - 1; i >= 0; i--)
        {
            int value = block[i];
            block[i] = (byte)((value << 1) | carry);
            carry = value >> 7;
        }
        block[^1] ^= (byte)((block.Length == 16 ? 0x87 : 0x1b) & -carry);
    }
}
