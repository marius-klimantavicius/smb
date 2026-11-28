using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Smb.Cryptography;

/// <summary>Counter with CBC-MAC authenticated encryption with selectable nonce and tag lengths.</summary>
public sealed class Ccm : IDisposable
{
    // The pinned go-smb2 client uses 0x7f80 here. The BCL uses the SP 800-38C value, 0xff00.
    internal const int CompatibilityAadThreshold = 0x7f80;
    private const int StandardAadThreshold = 0xff00;
    private readonly object _sync = new object();
    private readonly AesCcm? _native;
    private readonly CcmBlockCipher _fallback;
    private bool _disposed;

    public int NonceSize { get; }
    public int TagSize { get; }
    public ulong MaximumPayloadLength => ulong.MaxValue >> ((NonceSize - 7) * 8);

    public Ccm(ReadOnlySpan<byte> key, int nonceSize, int tagSize)
    {
        ValidateSizes(nonceSize, tagSize);
        NonceSize = nonceSize;
        TagSize = tagSize;

        using var aes = Aes.Create();
        aes.SetKey(key);
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        _fallback = new CcmBlockCipher(aes.CreateEncryptor());

        try
        {
            if (AesCcm.IsSupported)
                _native = new AesCcm(key);
        }
        catch
        {
            _fallback.Dispose();
            throw;
        }
    }

    /// <summary>Creates CCM and takes ownership of the supplied encryption transform.</summary>
    /// <param name="encryptor">A stateless, unpadded 16-byte block encryptor, such as AES-ECB.</param>
    public Ccm(ICryptoTransform encryptor, int nonceSize, int tagSize)
    {
        ArgumentNullException.ThrowIfNull(encryptor);
        ValidateSizes(nonceSize, tagSize);
        if (encryptor.InputBlockSize != 16 || encryptor.OutputBlockSize != 16)
            throw new ArgumentException("CCM requires a 16-byte block cipher.", nameof(encryptor));

        NonceSize = nonceSize;
        TagSize = tagSize;
        _fallback = new CcmBlockCipher(encryptor);
    }

    public void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData = default)
    {
        lock (_sync)
        {
            Validate(nonce, plaintext, ciphertext, tag, associatedData);
            if (UseNative(plaintext.Length, associatedData.Length))
                _native!.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
            else
                _fallback.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        }
    }

    /// <summary>Authenticates and decrypts a CCM ciphertext using the go-smb2 client profile.</summary>
    /// <exception cref="CryptographicException">The ciphertext authenticates and has an empty payload.</exception>
    public void Decrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData = default) =>
        Decrypt(nonce, ciphertext, tag, plaintext, associatedData, allowEmptyPayload: false);

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;

            _disposed = true;
            _native?.Dispose();
            _fallback.Dispose();
        }
    }

    internal void Decrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData, bool allowEmptyPayload)
    {
        lock (_sync)
        {
            Validate(nonce, ciphertext, plaintext, tag, associatedData);
            if (UseNative(ciphertext.Length, associatedData.Length))
                _native!.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
            else
                _fallback.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);

            // Apply the client length rule after tag verification. The server accepts authenticated empty payloads.
            if (ciphertext.IsEmpty && !allowEmptyPayload)
                ThrowEmptyCiphertext();
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowEmptyCiphertext() => throw new CryptographicException("cipher: incorrect ciphertext length given to CCM");
    }

    private bool UseNative(int payloadLength, int associatedDataLength) => _native is not null && payloadLength != 0 && (associatedDataLength < CompatibilityAadThreshold || associatedDataLength >= StandardAadThreshold);

    private void Validate(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> input, Span<byte> output, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (nonce.Length != NonceSize)
            ThrowInvalidNonceSize(NonceSize);
        if (tag.Length != TagSize)
            ThrowInvalidTagSize(TagSize);
        if ((ulong)input.Length > MaximumPayloadLength)
            ThrowPayloadTooLong();
        if (input.Length != output.Length)
            ThrowInvalidOutput("The input and output payload lengths must match.");
        if ((input.Overlaps(output, out var offset) && offset != 0) || tag.Overlaps(output) || nonce.Overlaps(output) || associatedData.Overlaps(output))
            ThrowInvalidOutput("The output may only overlap an identical input payload.");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidNonceSize(int nonceSize) => throw new ArgumentException($"The nonce must be {nonceSize} bytes.", nameof(nonce));

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidTagSize(int tagSize) => throw new ArgumentException($"The tag must be {tagSize} bytes.", nameof(tag));

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowPayloadTooLong() => throw new ArgumentException("The payload exceeds the maximum length for the configured nonce.", nameof(input));

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidOutput(string message) => throw new ArgumentException(message, nameof(output));
    }

    private static void ValidateSizes(int nonceSize, int tagSize)
    {
        if (nonceSize is < 7 or > 13)
            throw new ArgumentOutOfRangeException(nameof(nonceSize));
        if (tagSize is < 4 or > 16 || (tagSize & 1) != 0)
            throw new ArgumentOutOfRangeException(nameof(tagSize));
    }
}
