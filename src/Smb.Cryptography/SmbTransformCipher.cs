using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Smb.Cryptography;

public enum SmbCipherAlgorithm
{
    Aes128Ccm = 0x0001,
    Aes128Gcm = 0x0002,
}

public sealed class SmbTransformCipher : IDisposable
{
    public const int TransformHeaderSize = 52;
    private const ushort EncryptedFlag = 1;
    private const int TagSize = 16;
    private readonly Lock _sync = new Lock();
    private readonly Ccm? _ccm;
    private readonly AesGcm? _gcm;
    private volatile bool _disposed;

    private static ReadOnlySpan<byte> ProtocolId => [0xfd, (byte)'S', (byte)'M', (byte)'B'];

    public int NonceSize
    {
        get
        {
            lock (_sync)
                return _ccm?.NonceSize ?? 12;
        }
    }

    public SmbTransformCipher(ReadOnlySpan<byte> key, SmbCipherAlgorithm algorithm = SmbCipherAlgorithm.Aes128Ccm)
    {
        if (algorithm is not (SmbCipherAlgorithm.Aes128Ccm or SmbCipherAlgorithm.Aes128Gcm))
            throw new ArgumentOutOfRangeException(nameof(algorithm));
        if (key.Length != 16)
            throw new ArgumentException($"encryption: {algorithm} requires a 16-byte key, got {key.Length}", nameof(key));

        if (algorithm == SmbCipherAlgorithm.Aes128Ccm)
            _ccm = new Ccm(key, 11, TagSize);
        else
            _gcm = new AesGcm(key, TagSize);
    }

    public byte[] Seal(ReadOnlySpan<byte> message, ulong sessionId)
    {
        Span<byte> nonce = stackalloc byte[NonceSize];
        RandomNumberGenerator.Fill(nonce);
        return Seal(message, sessionId, nonce);
    }

    /// <summary>Authenticates a server transform and returns the plaintext in the original buffer.</summary>
    public Memory<byte> Open(Memory<byte> transform)
    {
        ValidateHeader(transform.Span);

        var originalSize = BinaryPrimitives.ReadUInt32LittleEndian(transform.Span.Slice(36, 4));
        var payload = transform[TransformHeaderSize..];
        if (originalSize != payload.Length)
            ThrowOriginalSizeMismatch(originalSize, payload.Length);

        Decrypt(transform.Span, payload.Span, allowEmptyCcmPayload: true);
        return payload;

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowOriginalSizeMismatch(uint expectedSize, int payloadLength) => throw new InvalidDataException($"encryption: OriginalMessageSize {expectedSize} != ciphertext {payloadLength}");
    }

    /// <summary>Validates the client receive checks and returns the authenticated message.</summary>
    public byte[] OpenClient(ReadOnlySpan<byte> transform, ulong sessionId)
    {
        ValidateHeader(transform);
        ThrowIfInvalidClientHeader(transform, sessionId);

        var message = new byte[transform.Length - TransformHeaderSize];
        Decrypt(transform, message, allowEmptyCcmPayload: false);
        return message;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static void ThrowIfInvalidClientHeader(ReadOnlySpan<byte> header, ulong expectedSessionId)
        {
            if (BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(42, 2)) != EncryptedFlag)
                ThrowInvalidClientHeader("encrypted flag is not on");
            if (BinaryPrimitives.ReadUInt64LittleEndian(header.Slice(44, 8)) != expectedSessionId)
                ThrowInvalidClientHeader("unknown session id returned");
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidClientHeader(string message) => throw new InvalidDataException(message);
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;

            _disposed = true;
            _ccm?.Dispose();
            _gcm?.Dispose();
        }
    }

    internal byte[] Seal(ReadOnlySpan<byte> message, ulong sessionId, ReadOnlySpan<byte> nonce)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (nonce.Length != NonceSize)
            ThrowInvalidNonceSize(NonceSize);

        var transform = new byte[checked(TransformHeaderSize + message.Length)];
        ProtocolId.CopyTo(transform);
        nonce.CopyTo(transform.AsSpan(20, NonceSize));
        BinaryPrimitives.WriteUInt32LittleEndian(transform.AsSpan(36, 4), (uint)message.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(transform.AsSpan(42, 2), EncryptedFlag);
        BinaryPrimitives.WriteUInt64LittleEndian(transform.AsSpan(44, 8), sessionId);

        var ciphertext = transform.AsSpan(TransformHeaderSize);
        var tag = transform.AsSpan(4, TagSize);
        ReadOnlySpan<byte> associatedData = transform.AsSpan(20, 32);

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_ccm is not null)
                _ccm.Encrypt(nonce, message, ciphertext, tag, associatedData);
            else
                _gcm!.Encrypt(nonce, message, ciphertext, tag, associatedData);
        }

        return transform;

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidNonceSize(int nonceSize) => throw new ArgumentException($"The nonce must be {nonceSize} bytes.", nameof(nonce));
    }

    private void ValidateHeader(ReadOnlySpan<byte> transform)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (transform.Length < TransformHeaderSize)
            ThrowInvalidHeader("encryption: transform shorter than header");
        if (!transform[..4].SequenceEqual(ProtocolId))
            ThrowInvalidHeader("encryption: bad transform protocol id");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidHeader(string message) => throw new InvalidDataException(message);
    }

    private void Decrypt(ReadOnlySpan<byte> transform, Span<byte> plaintext, bool allowEmptyCcmPayload)
    {
        var nonce = transform.Slice(20, NonceSize);
        var ciphertext = transform[TransformHeaderSize..];
        var tag = transform.Slice(4, TagSize);
        var associatedData = transform.Slice(20, 32);

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_ccm is not null)
                _ccm.Decrypt(nonce, ciphertext, tag, plaintext, associatedData, allowEmptyCcmPayload);
            else
                _gcm!.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
        }
    }
}