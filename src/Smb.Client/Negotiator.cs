using System.Security.Cryptography;
using Smb.Cryptography;
using Smb.Wire;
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

    private int specifiedDialect;

    public bool RequireMessageSigning { get; set; }

    /// <summary>The client GUID, or <see cref="Guid.Empty"/> to generate fresh wire bytes for each negotiate request.</summary>
    public Guid ClientGuid { get; set; }

    public SmbDialect SpecifiedDialect
    {
        get => (SmbDialect)Volatile.Read(ref specifiedDialect);
        set => Volatile.Write(ref specifiedDialect, (int)value);
    }

    internal void RememberWildcardFallback(SmbDialect offered) =>
        Interlocked.CompareExchange(ref specifiedDialect, (int)SmbDialect.Smb210, (int)offered);

    internal Negotiator Copy() => (Negotiator)MemberwiseClone();

    internal static void ValidateDialect(SmbDialect dialect)
    {
        if (dialect != SmbDialect.Default && !DefaultDialects.Contains(dialect))
            throw new SmbInternalException("unsupported dialect specified");
    }

    internal byte[] CreateRequest(SmbDialect dialect)
    {
        ValidateDialect(dialect);
        SmbDialect[] dialects = dialect == SmbDialect.Default ? DefaultDialects : [dialect];
        Span<byte> guid = stackalloc byte[16];
        if (ClientGuid == Guid.Empty)
            RandomNumberGenerator.Fill(guid);
        else
            ClientGuid.TryWriteBytes(guid);

        IReadOnlyList<ReadOnlyMemory<byte>>? contexts = null;
        if (dialects.Contains(SmbDialect.Smb311))
        {
            byte[] hash = ClientNegotiateWire.EncodeHashContext([(ushort)ClientWireConstants.SHA512], RandomNumberGenerator.GetBytes(32));
            byte[] cipher = ClientNegotiateWire.EncodeCipherContext(
                [(ushort)SmbCipherAlgorithm.Aes128Gcm, (ushort)SmbCipherAlgorithm.Aes128Ccm]);
            contexts = [hash, cipher];
        }

        return ClientNegotiateWire.EncodeRequest(RequireMessageSigning ? SigningRequired : SigningEnabled,
            ClientCapabilities, new WireId(guid), Array.ConvertAll(dialects, static value => (ushort)value), contexts);
    }

    internal NegotiatedParameters Decode(ReadOnlyMemory<byte> response, SmbDialect requested)
    {
        ClientNegotiateResponse fields = ClientResponseWire.DecodeNegotiate(response);
        SmbDialect dialect = (SmbDialect)fields.Dialect;
        if ((ushort)dialect != DialectWildcard &&
            (!DefaultDialects.Contains(dialect) || (requested != SmbDialect.Default && requested != dialect)))
            throw new SmbInvalidResponseException("unexpected dialect returned");

        bool requireSigning = RequireMessageSigning || (fields.SecurityMode & SigningRequired) != 0;
        uint capabilities = ClientCapabilities & fields.Capabilities;
        SmbCipherAlgorithm? cipher = null;
        bool usePreauth = false;
        if (dialect == SmbDialect.Smb311)
        {
            ReadOnlyMemory<byte> contexts = fields.Contexts;
            for (int i = 0; i < fields.ContextCount; i++)
            {
                ClientNegotiateContext context = ClientNegotiateWire.DecodeContext(contexts);
                switch (context.Type)
                {
                    case CtxPreauthIntegrity:
                        ushort[] algorithms = ClientNegotiateWire.DecodeHashContext(context.Data).Algorithms;
                        if (algorithms.Length != 1)
                            throw new SmbInvalidResponseException("multiple hash algorithms");
                        if (algorithms[0] != ClientWireConstants.SHA512)
                            throw new SmbInvalidResponseException("unknown hash algorithm");
                        usePreauth = true;
                        break;
                    case CtxEncryption:
                        ushort[] ciphers = ClientNegotiateWire.DecodeCipherContext(context.Data.Span);
                        if (ciphers.Length != 1)
                            throw new SmbInvalidResponseException("multiple cipher algorithms");
                        cipher = (SmbCipherAlgorithm)ciphers[0];
                        if (cipher is not (SmbCipherAlgorithm.Aes128Ccm or SmbCipherAlgorithm.Aes128Gcm))
                            throw new SmbInvalidResponseException("unknown cipher algorithm");
                        break;
                }
                contexts = context.Next <= contexts.Length ? contexts[context.Next..] : default;
            }
        }
        else if (dialect is SmbDialect.Smb300 or SmbDialect.Smb302)
        {
            cipher = SmbCipherAlgorithm.Aes128Ccm;
        }

        return new(dialect, requireSigning, capabilities, fields.MaxTransactSize, fields.MaxReadSize,
            fields.MaxWriteSize, usePreauth, cipher);
    }
}

internal readonly record struct NegotiatedParameters(
    SmbDialect Dialect, bool RequireSigning, uint Capabilities,
    uint MaxTransactSize, uint MaxReadSize, uint MaxWriteSize,
    bool UsePreauthentication, SmbCipherAlgorithm? Cipher);
