using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Smb.Cryptography;

public enum SmbCipherAlgorithm
{
    Aes128Ccm = 0x0001,
    Aes128Gcm = 0x0002
}

public sealed class SmbTransformCipher : IDisposable
{
    public const int TransformHeaderSize = 52;
    private const ushort EncryptedFlag = 1;
    private const int TagSize = 16;
    private static ReadOnlySpan<byte> ProtocolId => [0xfd, (byte)'S', (byte)'M', (byte)'B'];
    private readonly object sync = new();
    private readonly Ccm? ccm;
    private readonly AesGcm? gcm;
    private volatile bool disposed;

    public SmbTransformCipher(ReadOnlySpan<byte> key, SmbCipherAlgorithm algorithm = SmbCipherAlgorithm.Aes128Ccm)
    {
        if (algorithm is not (SmbCipherAlgorithm.Aes128Ccm or SmbCipherAlgorithm.Aes128Gcm))
            throw new ArgumentOutOfRangeException(nameof(algorithm));
        if (key.Length != 16)
            throw new ArgumentException($"encryption: {algorithm} requires a 16-byte key, got {key.Length}", nameof(key));

        if (algorithm == SmbCipherAlgorithm.Aes128Ccm)
            ccm = new Ccm(key, 11, TagSize);
        else
            gcm = new AesGcm(key, TagSize);
    }

    public int NonceSize => ccm?.NonceSize ?? 12;

    public byte[] Seal(ReadOnlySpan<byte> message, ulong sessionId)
    {
        Span<byte> nonce = stackalloc byte[NonceSize];
        RandomNumberGenerator.Fill(nonce);
        return Seal(message, sessionId, nonce);
    }

    internal byte[] Seal(ReadOnlySpan<byte> message, ulong sessionId, ReadOnlySpan<byte> nonce)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (nonce.Length != NonceSize)
            throw new ArgumentException($"The nonce must be {NonceSize} bytes.", nameof(nonce));

        byte[] transform = new byte[checked(TransformHeaderSize + message.Length)];
        ProtocolId.CopyTo(transform);
        nonce.CopyTo(transform.AsSpan(20, NonceSize));
        BinaryPrimitives.WriteUInt32LittleEndian(transform.AsSpan(36, 4), (uint)message.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(transform.AsSpan(42, 2), EncryptedFlag);
        BinaryPrimitives.WriteUInt64LittleEndian(transform.AsSpan(44, 8), sessionId);
        Span<byte> ciphertext = transform.AsSpan(TransformHeaderSize);
        Span<byte> tag = transform.AsSpan(4, TagSize);
        ReadOnlySpan<byte> associatedData = transform.AsSpan(20, 32);

        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (ccm is not null)
                ccm.Encrypt(nonce, message, ciphertext, tag, associatedData);
            else
                gcm!.Encrypt(nonce, message, ciphertext, tag, associatedData);
        }

        return transform;
    }

    /// <summary>Authenticates a server transform and returns the plaintext in the original buffer.</summary>
    public Memory<byte> Open(Memory<byte> transform)
    {
        ValidateHeader(transform.Span);
        uint originalSize = BinaryPrimitives.ReadUInt32LittleEndian(transform.Span.Slice(36, 4));
        Memory<byte> payload = transform[TransformHeaderSize..];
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

        byte[] message = new byte[transform.Length - TransformHeaderSize];
        Decrypt(transform, message, allowEmptyCcmPayload: false);
        return message;
    }

    public void Dispose()
    {
        lock (sync)
        {
            if (disposed)
                return;

            disposed = true;
            ccm?.Dispose();
            gcm?.Dispose();
        }
    }

    private void ValidateHeader(ReadOnlySpan<byte> transform)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (transform.Length < TransformHeaderSize)
            throw new InvalidDataException("encryption: transform shorter than header");
        if (!transform[..4].SequenceEqual(ProtocolId))
            throw new InvalidDataException("encryption: bad transform protocol id");
    }

    private void Decrypt(ReadOnlySpan<byte> transform, Span<byte> plaintext, bool allowEmptyCcmPayload)
    {
        ReadOnlySpan<byte> nonce = transform.Slice(20, NonceSize);
        ReadOnlySpan<byte> ciphertext = transform[TransformHeaderSize..];
        ReadOnlySpan<byte> tag = transform.Slice(4, TagSize);
        ReadOnlySpan<byte> associatedData = transform.Slice(20, 32);

        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (ccm is not null)
                ccm.Decrypt(nonce, ciphertext, tag, plaintext, associatedData, allowEmptyCcmPayload);
            else
                gcm!.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
        }
    }
}
