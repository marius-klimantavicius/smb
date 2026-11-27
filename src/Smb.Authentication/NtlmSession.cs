using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Smb.Authentication;

/// <summary>NTLM message protection for an authenticated session.</summary>
public sealed class NtlmSession : IDisposable
{
    private const int TagLength = 16;
    private readonly byte[] _exportedSessionKey;
    private readonly Direction _outbound;
    private readonly Direction _inbound;
    private readonly object _gate = new object();
    private bool _disposed;

    public string User { get; }
    public NtlmTargetInfo TargetInfo { get; }
    public NtlmTargetInfo InfoMap => TargetInfo;
    public NtlmFlags NegotiatedFlags { get; }
    public int SignatureLength => TagLength;
    public int Overhead => TagLength;

    public byte[] SessionKey
    {
        get
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return _exportedSessionKey.ToArray();
            }
        }
    }

    internal NtlmSession(string user, NtlmFlags flags, byte[] exportedSessionKey, NtlmTargetInfo targetInfo,
        bool isClient = true)
    {
        User = user;
        NegotiatedFlags = flags;
        TargetInfo = targetInfo;
        _exportedSessionKey = exportedSessionKey;
        _outbound = new Direction(flags, exportedSessionKey, isClient);
        _inbound = new Direction(flags, exportedSessionKey, !isClient);
    }

    public byte[]? Sum(ReadOnlySpan<byte> message, ref uint sequenceNumber) => Sign(message, ref sequenceNumber);

    public byte[]? Sign(ReadOnlySpan<byte> message, ref uint sequenceNumber)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if ((NegotiatedFlags & NtlmFlags.Sign) == 0)
            {
                sequenceNumber = 0;
                return null;
            }

            var signature = new byte[TagLength];
            _outbound.Sign(message, ref sequenceNumber, signature);
            return signature;
        }
    }

    public bool CheckSum(ReadOnlySpan<byte> signature, ReadOnlySpan<byte> message, ref uint sequenceNumber) =>
        Verify(signature, message, ref sequenceNumber);

    public bool Verify(ReadOnlySpan<byte> signature, ReadOnlySpan<byte> message, ref uint sequenceNumber)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if ((NegotiatedFlags & NtlmFlags.Sign) == 0 || signature.Length != TagLength)
            {
                sequenceNumber = 0;
                return (NegotiatedFlags & NtlmFlags.Sign) == 0 && signature.IsEmpty;
            }

            return VerifyCore(signature, message, ref sequenceNumber);
        }
    }

    /// <summary>Produces an NTLM signature followed by the protected message.</summary>
    public byte[] Seal(ReadOnlySpan<byte> message, ref uint sequenceNumber) =>
        Seal(default, message, ref sequenceNumber);

    public byte[] Seal(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> message, ref uint sequenceNumber)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var bytes = new byte[checked(prefix.Length + TagLength + message.Length)];
            prefix.CopyTo(bytes);
            var protectedMessage = bytes.AsSpan(prefix.Length);
            var payload = protectedMessage[TagLength..];
            if ((NegotiatedFlags & NtlmFlags.Seal) != 0)
                _outbound.KeyStream.Xor(message, payload);
            else if ((NegotiatedFlags & NtlmFlags.Sign) != 0)
                message.CopyTo(payload);

            if ((NegotiatedFlags & (NtlmFlags.Sign | NtlmFlags.Seal)) != 0)
                _outbound.Sign(message, ref sequenceNumber, protectedMessage[..TagLength]);

            return bytes;
        }
    }

    /// <summary>Authenticates a protected NTLM message and returns its plaintext.</summary>
    public byte[] Unseal(ReadOnlySpan<byte> protectedMessage, ref uint sequenceNumber) =>
        Unseal(default, protectedMessage, ref sequenceNumber);

    public byte[] Unseal(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> protectedMessage, ref uint sequenceNumber)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (protectedMessage.Length < TagLength)
            {
                sequenceNumber = 0;
                throw new InvalidNtlmMessageException("ntlmssp: truncated protected message");
            }

            var bytes = new byte[checked(prefix.Length + protectedMessage.Length - TagLength)];
            var message = bytes.AsSpan(prefix.Length);
            var payload = protectedMessage[TagLength..];
            if ((NegotiatedFlags & NtlmFlags.Seal) != 0)
                _inbound.KeyStream.Xor(payload, message);
            else
                payload.CopyTo(message);

            var signature = protectedMessage[..TagLength];
            var authenticated = (NegotiatedFlags & (NtlmFlags.Sign | NtlmFlags.Seal)) != 0
                ? VerifyCore(signature, message, ref sequenceNumber)
                : !signature.ContainsAnyExcept((byte)0);
            if (!authenticated)
            {
                CryptographicOperations.ZeroMemory(message);
                sequenceNumber = 0;
                throw new AuthenticationException("signature mismatch");
            }

            prefix.CopyTo(bytes);
            return bytes;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            _disposed = true;
            CryptographicOperations.ZeroMemory(_exportedSessionKey);
            _outbound.Dispose();
            _inbound.Dispose();
        }
    }

    private bool VerifyCore(ReadOnlySpan<byte> signature, ReadOnlySpan<byte> message, ref uint sequenceNumber)
    {
        Span<byte> expected = stackalloc byte[TagLength];
        _inbound.Sign(message, ref sequenceNumber, expected);
        var matches = CryptographicOperations.FixedTimeEquals(signature, expected);
        CryptographicOperations.ZeroMemory(expected);
        if (!matches)
            sequenceNumber = 0;
        return matches;
    }

    private sealed class Direction : IDisposable
    {
        private readonly NtlmFlags _flags;
        private readonly byte[] _signingKey;

        internal NtlmKeyStream KeyStream { get; }

        internal Direction(NtlmFlags flags, ReadOnlySpan<byte> key, bool fromClient)
        {
            _flags = flags;
            var signingLabel = fromClient
                ? "session key to client-to-server signing key magic constant\0"u8
                : "session key to server-to-client signing key magic constant\0"u8;
            _signingKey = (flags & NtlmFlags.ExtendedSessionSecurity) != 0 ? DeriveKey(key, signingLabel) : [];
            var sealingKey = MakeSealingKey(flags, key, fromClient);
            try
            {
                KeyStream = new NtlmKeyStream(sealingKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(sealingKey);
            }
        }

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(_signingKey);
            KeyStream.Dispose();
        }

        internal void Sign(ReadOnlySpan<byte> message, ref uint sequenceNumber, Span<byte> signature)
        {
            signature.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(signature, 1);
            if ((_flags & NtlmFlags.ExtendedSessionSecurity) != 0)
            {
                var checksum = signature[4..12];
                var sequence = signature[12..16];
                BinaryPrimitives.WriteUInt32LittleEndian(sequence, sequenceNumber);
                var hmac = NtlmCrypto.HmacMd5(_signingKey, sequence, message);
                hmac.AsSpan(0, checksum.Length).CopyTo(checksum);
                CryptographicOperations.ZeroMemory(hmac);
                if ((_flags & NtlmFlags.KeyExchange) != 0)
                    KeyStream.Xor(checksum, checksum);
                sequenceNumber = unchecked(sequenceNumber + 1);
            }
            else
            {
                BinaryPrimitives.WriteUInt32LittleEndian(signature[8..], Crc32(message));
                KeyStream.Xor(signature[4..16], signature[4..16]);
                var sequence = BinaryPrimitives.ReadUInt32LittleEndian(signature[12..]);
                BinaryPrimitives.WriteUInt32LittleEndian(signature[12..], sequence ^ sequenceNumber);
                signature[4..8].Clear();
                if ((_flags & NtlmFlags.Datagram) == 0)
                    sequenceNumber = unchecked(sequenceNumber + 1);
            }
        }

        private static uint Crc32(ReadOnlySpan<byte> bytes)
        {
            var crc = uint.MaxValue;
            foreach (var value in bytes)
            {
                crc ^= value;
                for (var bit = 0; bit < 8; bit++)
                    crc = (crc & 1) == 0 ? crc >> 1 : (crc >> 1) ^ 0xEDB88320;
            }
            return ~crc;
        }

        private static byte[] MakeSealingKey(NtlmFlags flags, ReadOnlySpan<byte> key, bool fromClient)
        {
            var negotiate56 = (flags & NtlmFlags.Negotiate56) != 0;
            if ((flags & NtlmFlags.ExtendedSessionSecurity) != 0)
            {
                var length = (flags & NtlmFlags.Negotiate128) != 0 ? 16 : negotiate56 ? 7 : 5;
                var label = fromClient
                    ? "session key to client-to-server sealing key magic constant\0"u8
                    : "session key to server-to-client sealing key magic constant\0"u8;
                return DeriveKey(key[..length], label);
            }

            if ((flags & NtlmFlags.LanManagerKey) == 0)
                return key.ToArray();

            var shortKey = new byte[8];
            if (negotiate56)
            {
                key[..7].CopyTo(shortKey);
                shortKey[7] = 0xA0;
            }
            else
            {
                key[..5].CopyTo(shortKey);
                shortKey[5] = 0xE5;
                shortKey[6] = 0x38;
                shortKey[7] = 0xB0;
            }
            return shortKey;
        }

        private static byte[] DeriveKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> magic)
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
            hash.AppendData(key);
            hash.AppendData(magic);
            return hash.GetHashAndReset();
        }
    }
}

public sealed record NtlmTargetInfo
{
    public string NetBiosComputerName { get; init; }
    public string NetBiosDomainName { get; init; }
    public string DnsComputerName { get; init; }
    public string DnsDomainName { get; init; }
    public string DnsTreeName { get; init; }

    public NtlmTargetInfo(
        string NetBiosComputerName,
        string NetBiosDomainName,
        string DnsComputerName,
        string DnsDomainName,
        string DnsTreeName)
    {
        this.NetBiosComputerName = NetBiosComputerName;
        this.NetBiosDomainName = NetBiosDomainName;
        this.DnsComputerName = DnsComputerName;
        this.DnsDomainName = DnsDomainName;
        this.DnsTreeName = DnsTreeName;
    }

    public void Deconstruct(
        out string NetBiosComputerName,
        out string NetBiosDomainName,
        out string DnsComputerName,
        out string DnsDomainName,
        out string DnsTreeName)
    {
        NetBiosComputerName = this.NetBiosComputerName;
        NetBiosDomainName = this.NetBiosDomainName;
        DnsComputerName = this.DnsComputerName;
        DnsDomainName = this.DnsDomainName;
        DnsTreeName = this.DnsTreeName;
    }
}
