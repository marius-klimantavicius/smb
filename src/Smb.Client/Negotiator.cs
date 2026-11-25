using System.Security.Cryptography;
using Smb.Cryptography;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

public enum SmbDialect : ushort
{
    Default = 0,
    Smb202 = DialectSMB202,
    Smb210 = DialectSMB21,
    Smb300 = DialectSMB30,
    Smb302 = DialectSMB302,
    Smb311 = DialectSMB311
}

/// <summary>Controls the SMB negotiate request.</summary>
public sealed class Negotiator
{
    internal const uint ClientCapabilities = CapLargeMTU | CapEncryption;
    private static readonly SmbDialect[] DefaultDialects =
        [SmbDialect.Smb311, SmbDialect.Smb302, SmbDialect.Smb300, SmbDialect.Smb210, SmbDialect.Smb202];

    public bool RequireMessageSigning { get; init; }
    public Guid ClientGuid { get; init; }
    public SmbDialect SpecifiedDialect { get; init; }

    internal byte[] CreateRequest(SmbDialect dialect)
    {
        if (dialect != SmbDialect.Default && !DefaultDialects.Contains(dialect))
            throw new SmbInternalException("unsupported dialect specified");

        SmbDialect[] dialects = dialect == SmbDialect.Default ? DefaultDialects : [dialect];
        bool contexts = dialects.Contains(SmbDialect.Smb311);
        int length = 36 + 2 * dialects.Length;
        int preauth = Align8(length);
        int encryption = Align8(preauth + 46);
        if (contexts)
            length = encryption + 14;

        byte[] packet = Request(36, length);
        Span<byte> body = packet.Body();
        Put16(body[2..], (ushort)dialects.Length);
        Put16(body[4..], RequireMessageSigning ? SigningRequired : SigningEnabled);
        Put32(body[8..], ClientCapabilities);
        if (ClientGuid == Guid.Empty)
            RandomNumberGenerator.Fill(body[12..28]);
        else
            ClientGuid.TryWriteBytes(body[12..28]);
        for (int i = 0; i < dialects.Length; i++)
            Put16(body[(36 + 2 * i)..], (ushort)dialects[i]);

        if (contexts)
        {
            Put32(body[28..], (uint)(HeaderSize + preauth));
            Put16(body[32..], 2);

            Span<byte> hash = body[preauth..];
            Put16(hash, CtxPreauthIntegrity);
            Put16(hash[2..], 38);
            Put16(hash[8..], 1);
            Put16(hash[10..], 32);
            Put16(hash[12..], 1);
            RandomNumberGenerator.Fill(hash[14..46]);

            Span<byte> cipher = body[encryption..];
            Put16(cipher, CtxEncryption);
            Put16(cipher[2..], 6);
            Put16(cipher[8..], 2);
            Put16(cipher[10..], (ushort)SmbCipherAlgorithm.Aes128Gcm);
            Put16(cipher[12..], (ushort)SmbCipherAlgorithm.Aes128Ccm);
        }

        return packet;
    }

    internal NegotiatedParameters Decode(ReadOnlyMemory<byte> response, SmbDialect requested)
    {
        ReadOnlySpan<byte> body = response.Span;
        Check(body, 64, 65, "negotiate response");
        _ = Buffer(response, U16(body[56..]), U16(body[58..]), 64, "negotiate response");

        SmbDialect dialect = (SmbDialect)U16(body[4..]);
        if ((ushort)dialect != DialectWildcard &&
            (!DefaultDialects.Contains(dialect) || (requested != SmbDialect.Default && requested != dialect)))
            throw new SmbInvalidResponseException("unexpected dialect returned");

        bool requireSigning = RequireMessageSigning || (U16(body[2..]) & SigningRequired) != 0;
        uint capabilities = ClientCapabilities & U32(body[24..]);
        SmbCipherAlgorithm? cipher = null;
        bool usePreauth = false;

        if (dialect == SmbDialect.Smb311)
        {
            uint start = U32(body[60..]);
            int count = U16(body[6..]);
            if ((start & 7) != 0 || start > HeaderSize + body.Length ||
                (count != 0 && start < HeaderSize + 64))
                throw Broken("negotiate response");

            int offset = (int)start - HeaderSize;
            for (int i = 0; i < count; i++)
            {
                if (body.Length - offset < 8)
                    throw Broken("negotiate context");
                ReadOnlySpan<byte> context = body[offset..];
                int length = U16(context[2..]);
                if (length > context.Length - 8)
                    throw Broken("negotiate context");
                ReadOnlySpan<byte> data = context.Slice(8, length);
                switch (U16(context))
                {
                    case CtxPreauthIntegrity:
                        if (data.Length < 4 || 4 + U16(data) * 2 + U16(data[2..]) > data.Length)
                            throw Broken("hash context data");
                        if (U16(data) != 1)
                            throw new SmbInvalidResponseException("multiple hash algorithms");
                        if (U16(data[4..]) != 1)
                            throw new SmbInvalidResponseException("unknown hash algorithm");
                        usePreauth = true;
                        break;
                    case CtxEncryption:
                        if (data.Length < 2 || 2 + U16(data) * 2 > data.Length)
                            throw Broken("cipher context data");
                        if (U16(data) != 1)
                            throw new SmbInvalidResponseException("multiple cipher algorithms");
                        cipher = (SmbCipherAlgorithm)U16(data[2..]);
                        if (cipher is not (SmbCipherAlgorithm.Aes128Ccm or SmbCipherAlgorithm.Aes128Gcm))
                            throw new SmbInvalidResponseException("unknown cipher algorithm");
                        break;
                }
                offset += Align8(8 + length);
            }
        }
        else if (dialect is SmbDialect.Smb300 or SmbDialect.Smb302)
        {
            cipher = SmbCipherAlgorithm.Aes128Ccm;
        }

        return new(dialect, requireSigning, capabilities, U32(body[28..]), U32(body[32..]),
            U32(body[36..]), usePreauth, cipher);
    }
}

internal readonly record struct NegotiatedParameters(
    SmbDialect Dialect, bool RequireSigning, uint Capabilities,
    uint MaxTransactSize, uint MaxReadSize, uint MaxWriteSize,
    bool UsePreauthentication, SmbCipherAlgorithm? Cipher);
