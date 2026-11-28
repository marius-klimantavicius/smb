using System.Buffers.Binary;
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
    private readonly object _sync = new object();
    private readonly Ccm? _ccm;
    private readonly AesGcm? _gcm;
    private volatile bool _disposed;
    private static ReadOnlySpan<byte> ProtocolId => [0xfd, (byte)'S', (byte)'M', (byte)'B'];

    public int NonceSize => _ccm?.NonceSize ?? 12;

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
            throw new InvalidDataException($"encryption: OriginalMessageSize {originalSize} != ciphertext {payload.Length}");

        Decrypt(transform.Span, payload.Span, allowEmptyCcmPayload: true);
        return payload;
    }

    /// <summary>Validates the client receive checks and returns the authenticated message.</summary>
    public byte[] OpenClient(ReadOnlySpan<byte> transform, ulong sessionId)
    {
        ValidateHeader(transform);
        if (BinaryPrimitives.ReadUInt16LittleEndian(transform.Slice(42, 2)) != EncryptedFlag)
            throw new InvalidDataException("encrypted flag is not on");
        if (BinaryPrimitives.ReadUInt64LittleEndian(transform.Slice(44, 8)) != sessionId)
            throw new InvalidDataException("unknown session id returned");

        var message = new byte[transform.Length - TransformHeaderSize];
        Decrypt(transform, message, allowEmptyCcmPayload: false);
        return message;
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
            throw new ArgumentException($"The nonce must be {NonceSize} bytes.", nameof(nonce));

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
    }

    private void ValidateHeader(ReadOnlySpan<byte> transform)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (transform.Length < TransformHeaderSize)
            throw new InvalidDataException("encryption: transform shorter than header");
        if (!transform[..4].SequenceEqual(ProtocolId))
            throw new InvalidDataException("encryption: bad transform protocol id");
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
