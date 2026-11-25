using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Smb.Authentication;

public sealed class NtlmSession : IDisposable
{
    private readonly NtlmFlags flags;
    private readonly byte[] exportedSessionKey;
    private readonly byte[] clientSigningKey;
    private readonly byte[] serverSigningKey;
    private readonly NtlmKeyStream clientKeyStream;
    private readonly NtlmKeyStream serverKeyStream;
    private bool disposed;

    internal NtlmSession(string user, NtlmFlags flags, byte[] exportedSessionKey, NtlmTargetInfo targetInfo)
    {
        User = user;
        TargetInfo = targetInfo;
        this.flags = flags;
        this.exportedSessionKey = exportedSessionKey;
        clientSigningKey = DeriveKey(exportedSessionKey, "session key to client-to-server signing key magic constant\0"u8);
        serverSigningKey = DeriveKey(exportedSessionKey, "session key to server-to-client signing key magic constant\0"u8);

        int sealingKeyLength = flags.HasFlag(NtlmFlags.Negotiate128) ? 16 :
            flags.HasFlag(NtlmFlags.Negotiate56) ? 7 : 5;
        byte[] clientSealingKey = DeriveKey(exportedSessionKey.AsSpan(0, sealingKeyLength),
            "session key to client-to-server sealing key magic constant\0"u8);
        byte[] serverSealingKey = DeriveKey(exportedSessionKey.AsSpan(0, sealingKeyLength),
            "session key to server-to-client sealing key magic constant\0"u8);
        clientKeyStream = new NtlmKeyStream(clientSealingKey);
        serverKeyStream = new NtlmKeyStream(serverSealingKey);
        CryptographicOperations.ZeroMemory(clientSealingKey);
        CryptographicOperations.ZeroMemory(serverSealingKey);
    }

    public string User { get; }
    public NtlmTargetInfo TargetInfo { get; }
    public int SignatureLength => 16;

    public byte[] SessionKey
    {
        get
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return exportedSessionKey.ToArray();
        }
    }

    public byte[]? Sign(ReadOnlySpan<byte> message, ref uint sequenceNumber)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (!flags.HasFlag(NtlmFlags.Sign))
        {
            sequenceNumber = 0;
            return null;
        }

        return ComputeSignature(message, ref sequenceNumber, clientSigningKey, clientKeyStream);
    }

    public bool Verify(ReadOnlySpan<byte> signature, ReadOnlySpan<byte> message, ref uint sequenceNumber)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (!flags.HasFlag(NtlmFlags.Sign) || signature.Length != SignatureLength)
        {
            sequenceNumber = 0;
            return !flags.HasFlag(NtlmFlags.Sign) && signature.IsEmpty;
        }

        byte[] expected = ComputeSignature(message, ref sequenceNumber, serverSigningKey, serverKeyStream);
        bool matches = CryptographicOperations.FixedTimeEquals(signature, expected);
        if (!matches)
            sequenceNumber = 0;
        return matches;
    }

    private byte[] ComputeSignature(
        ReadOnlySpan<byte> message,
        ref uint sequenceNumber,
        ReadOnlySpan<byte> signingKey,
        NtlmKeyStream keyStream)
    {
        byte[] signature = new byte[SignatureLength];
        Span<byte> checksum = signature.AsSpan(4, 8);
        Span<byte> sequence = signature.AsSpan(12, 4);
        BinaryPrimitives.WriteUInt32LittleEndian(signature, 1);
        BinaryPrimitives.WriteUInt32LittleEndian(sequence, sequenceNumber);
        byte[] hmac = NtlmCrypto.HmacMd5(signingKey, sequence, message);
        hmac.AsSpan(0, 8).CopyTo(checksum);
        CryptographicOperations.ZeroMemory(hmac);
        if (flags.HasFlag(NtlmFlags.KeyExchange))
            keyStream.Xor(checksum, checksum);
        sequenceNumber = unchecked(sequenceNumber + 1);
        return signature;
    }

    private static byte[] DeriveKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> magic)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        hash.AppendData(key);
        hash.AppendData(magic);
        return hash.GetHashAndReset();
    }

    public void Dispose()
    {
        if (disposed)
            return;
        disposed = true;
        CryptographicOperations.ZeroMemory(exportedSessionKey);
        CryptographicOperations.ZeroMemory(clientSigningKey);
        CryptographicOperations.ZeroMemory(serverSigningKey);
        clientKeyStream.Dispose();
        serverKeyStream.Dispose();
    }
}

public sealed record NtlmTargetInfo(
    string NetBiosComputerName,
    string NetBiosDomainName,
    string DnsComputerName,
    string DnsDomainName,
    string DnsTreeName);
