using System.Buffers.Binary;

namespace Smb.Kerberos;

/// <summary>The wire envelope of a PAC credential information buffer.</summary>
public sealed class PacCredentialsInfo
{
    /// <summary>Gets the encoded 32-bit version.</summary>
    public uint Version { get; }

    /// <summary>Gets the encoded 32-bit encryption type identifier.</summary>
    public uint EType { get; }

    /// <summary>Gets the owned copy of the opaque encrypted payload.</summary>
    public ReadOnlyMemory<byte> PACCredentialDataEncrypted { get; }

    /// <summary>Constructs an envelope from caller-supplied values and copies the payload.</summary>
    public PacCredentialsInfo(uint version, uint eType, ReadOnlySpan<byte> pacCredentialDataEncrypted)
        : this(version, eType, pacCredentialDataEncrypted, pacCredentialDataEncrypted.Length)
    {
    }

    internal PacCredentialsInfo(uint version, uint eType, ReadOnlySpan<byte> bytesRead, int payloadLength)
    {
        Version = version;
        EType = eType;
        var payload = new byte[payloadLength];
        bytesRead.CopyTo(payload);
        PACCredentialDataEncrypted = payload;
    }
}

public sealed partial class KerberosPac
{
    /// <summary>Decodes the first credential information buffer (type 2), or returns null if absent.</summary>
    /// <exception cref="PacCredentialsInfoException">The first credential information buffer is malformed.</exception>
    public PacCredentialsInfo? CredentialsInfo
    {
        get
        {
            foreach (var buffer in Buffers)
            {
                if (buffer.Type == 2)
                    return DecodeCredentialsInfo(buffer.Data.Span);
            }
            return null;
        }
    }

    /// <summary>Decodes the version-zero header and copies the remaining bytes as opaque ciphertext.</summary>
    /// <exception cref="PacCredentialsInfoException">The header is truncated, the version is nonzero, or the pinned reader reports a short payload read.</exception>
    public static PacCredentialsInfo DecodeCredentialsInfo(ReadOnlySpan<byte> encoding)
    {
        if (encoding.Length < sizeof(uint))
            throw TruncatedHeader(encoding.Length);
        var version = BinaryPrimitives.ReadUInt32LittleEndian(encoding);
        if (version != 0)
            throw new PacCredentialsInfoException("credentials info version is not zero", new PacCredentialsInfo(version, 0, []));
        if (encoding.Length < 2 * sizeof(uint))
            throw TruncatedHeader(encoding.Length - sizeof(uint));
        var eType = BinaryPrimitives.ReadUInt32LittleEndian(encoding[sizeof(uint)..]);
        var payload = encoding[(2 * sizeof(uint))..];
        // The pinned RPC reader fills its 4096-byte buffer on the first header field.
        // A single payload read consumes only the bytes left in that buffer.
        const int available = 4096 - 2 * sizeof(uint);
        if (payload.Length > available)
            throw new PacCredentialsInfoException("error reading PAC Credetials Data: error reading bytes from stream: <nil>",
                new PacCredentialsInfo(version, eType, payload[..available], payload.Length));
        return new PacCredentialsInfo(version, eType, payload);
    }

    private static PacCredentialsInfoException TruncatedHeader(int remainingBytes) => new PacCredentialsInfoException(remainingBytes == 0 ? "error reading bytes from stream: EOF" : "error reading bytes from stream: <nil>", new PacCredentialsInfo(0, 0, []));
}

/// <summary>Reports an envelope read failure and the fields populated before the error.</summary>
public sealed class PacCredentialsInfoException : FormatException
{
    public PacCredentialsInfo PartialValue { get; }

    internal PacCredentialsInfoException(string message, PacCredentialsInfo partialValue) : base(message)
    {
        PartialValue = partialValue;
    }
}
