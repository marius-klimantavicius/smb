using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Smb.Cryptography;

public enum SmbSigningAlgorithm
{
    HmacSha256,
    AesCmac,
}

public sealed class SmbSigner : IDisposable
{
    private const int SignatureOffset = 48;
    private const int SignatureSize = 16;
    private const int HeaderSize = SignatureOffset + SignatureSize;
    private const uint SignedFlag = 0x00000008;
    private readonly object _sync = new object();
    private readonly Cmac? _cmac;
    private readonly byte[]? _hmacKey;
    private bool _disposed;

    public SmbSigner(ReadOnlySpan<byte> key, SmbSigningAlgorithm algorithm = SmbSigningAlgorithm.AesCmac)
    {
        if (algorithm is not (SmbSigningAlgorithm.HmacSha256 or SmbSigningAlgorithm.AesCmac))
            throw new ArgumentOutOfRangeException(nameof(algorithm));
        if (algorithm == SmbSigningAlgorithm.AesCmac && key.Length != 16)
            throw new ArgumentException("signing: AES-128-CMAC requires a 16-byte key", nameof(key));

        if (algorithm == SmbSigningAlgorithm.AesCmac)
            _cmac = AesCmac.Create(key, useBulk: true);
        else
            _hmacKey = key.ToArray();
    }

    /// <summary>Clears the signature field and writes the new signature, as the Go server does.</summary>
    public void Sign(Span<byte> message)
    {
        lock (_sync)
        {
            ValidateMessage(message);
            message.Slice(SignatureOffset, SignatureSize).Clear();
            WriteSignature(message);
        }
    }

    /// <summary>Sets the signed flag and signs the current bytes of a client message.</summary>
    /// <remarks>The caller should supply a freshly encoded packet with an empty signature field.</remarks>
    public void SignClient(Span<byte> message)
    {
        lock (_sync)
        {
            ValidateMessage(message);

            var flags = message.Slice(16, 4);
            BinaryPrimitives.WriteUInt32LittleEndian(flags, BinaryPrimitives.ReadUInt32LittleEndian(flags) | SignedFlag);
            WriteSignature(message);
        }
    }

    /// <summary>Recomputes the signature in place, even when verification fails.</summary>
    public bool Verify(Span<byte> message)
    {
        lock (_sync)
        {
            ValidateMessage(message);
            Span<byte> signature = stackalloc byte[SignatureSize];

            var field = message.Slice(SignatureOffset, SignatureSize);
            field.CopyTo(signature);
            field.Clear();
            WriteSignature(message);
            return CryptographicOperations.FixedTimeEquals(signature, field);
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;

            _disposed = true;
            _cmac?.Dispose();
            if (_hmacKey is not null)
                CryptographicOperations.ZeroMemory(_hmacKey);
        }
    }

    private void ValidateMessage(ReadOnlySpan<byte> message)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (message.Length < HeaderSize)
            ThrowMessageTooShort();

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowMessageTooShort() => throw new ArgumentException("signing: message shorter than header", nameof(message));
    }

    private void WriteSignature(Span<byte> message)
    {
        var destination = message.Slice(SignatureOffset, SignatureSize);
        if (_cmac is not null)
        {
            _cmac.HashMessage(message, destination);
            return;
        }

        Span<byte> hash = stackalloc byte[32];
        HMACSHA256.HashData(_hmacKey!, message, hash);
        hash[..SignatureSize].CopyTo(destination);
        CryptographicOperations.ZeroMemory(hash);
    }
}
