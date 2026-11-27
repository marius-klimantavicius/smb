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

    private int _specifiedDialect;

    public bool RequireMessageSigning { get; set; }

    /// <summary>The client GUID, or <see cref="Guid.Empty"/> to generate fresh wire bytes for each negotiate request.</summary>
    public Guid ClientGuid { get; set; }

    public SmbDialect SpecifiedDialect
    {
        get => (SmbDialect)Volatile.Read(ref _specifiedDialect);
        set => Volatile.Write(ref _specifiedDialect, (int)value);
    }

    internal void RememberWildcardFallback(SmbDialect offered) =>
        Interlocked.CompareExchange(ref _specifiedDialect, (int)SmbDialect.Smb210, (int)offered);

    internal Negotiator Copy() => (Negotiator)MemberwiseClone();

    internal static void ValidateDialect(SmbDialect dialect)
    {
        if (dialect != SmbDialect.Default && !DefaultDialects.Contains(dialect))
            throw new SmbInternalException("unsupported dialect specified");
    }

    internal byte[] CreateRequest(SmbDialect dialect)
    {
        ValidateDialect(dialect);
        var dialects = dialect == SmbDialect.Default ? DefaultDialects : [dialect];
        Span<byte> guid = stackalloc byte[16];
        if (ClientGuid == Guid.Empty)
            RandomNumberGenerator.Fill(guid);
        else
            ClientGuid.TryWriteBytes(guid);

        IReadOnlyList<ReadOnlyMemory<byte>>? contexts = null;
        if (dialects.Contains(SmbDialect.Smb311))
        {
            var hash = ClientNegotiateWire.EncodeHashContext([(ushort)ClientWireConstants.SHA512], RandomNumberGenerator.GetBytes(32));
            var cipher = ClientNegotiateWire.EncodeCipherContext(
                [(ushort)SmbCipherAlgorithm.Aes128Gcm, (ushort)SmbCipherAlgorithm.Aes128Ccm]);
            contexts = [hash, cipher];
        }

        return ClientNegotiateWire.EncodeRequest(RequireMessageSigning ? SigningRequired : SigningEnabled,
            ClientCapabilities, new WireId(guid), Array.ConvertAll(dialects, static value => (ushort)value), contexts);
    }

    internal NegotiatedParameters Decode(ReadOnlyMemory<byte> response, SmbDialect requested)
    {
        var fields = ClientResponseWire.DecodeNegotiate(response);
        var dialect = (SmbDialect)fields.Dialect;
        if ((ushort)dialect != DialectWildcard &&
            (!DefaultDialects.Contains(dialect) || (requested != SmbDialect.Default && requested != dialect)))
            throw new SmbInvalidResponseException("unexpected dialect returned");

        var requireSigning = RequireMessageSigning || (fields.SecurityMode & SigningRequired) != 0;
        var capabilities = ClientCapabilities & fields.Capabilities;
        SmbCipherAlgorithm? cipher = null;
        var usePreauth = false;
        if (dialect == SmbDialect.Smb311)
        {
            var contexts = fields.Contexts;
            for (var i = 0; i < fields.ContextCount; i++)
            {
                var context = ClientNegotiateWire.DecodeContext(contexts);
                switch (context.Type)
                {
                    case CtxPreauthIntegrity:
                        var algorithms = ClientNegotiateWire.DecodeHashContext(context.Data).Algorithms;
                        if (algorithms.Length != 1)
                            throw new SmbInvalidResponseException("multiple hash algorithms");
                        if (algorithms[0] != ClientWireConstants.SHA512)
                            throw new SmbInvalidResponseException("unknown hash algorithm");
                        usePreauth = true;
                        break;
                    case CtxEncryption:
                        var ciphers = ClientNegotiateWire.DecodeCipherContext(context.Data.Span);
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

        return new NegotiatedParameters(dialect, requireSigning, capabilities, fields.MaxTransactSize, fields.MaxReadSize,
            fields.MaxWriteSize, usePreauth, cipher);
    }
}

internal readonly record struct NegotiatedParameters
{
    public SmbDialect Dialect { get; init; }
    public bool RequireSigning { get; init; }
    public uint Capabilities { get; init; }
    public uint MaxTransactSize { get; init; }
    public uint MaxReadSize { get; init; }
    public uint MaxWriteSize { get; init; }
    public bool UsePreauthentication { get; init; }
    public SmbCipherAlgorithm? Cipher { get; init; }

    public NegotiatedParameters(
        SmbDialect Dialect,
        bool RequireSigning,
        uint Capabilities,
        uint MaxTransactSize,
        uint MaxReadSize,
        uint MaxWriteSize,
        bool UsePreauthentication,
        SmbCipherAlgorithm? Cipher)
    {
        this.Dialect = Dialect;
        this.RequireSigning = RequireSigning;
        this.Capabilities = Capabilities;
        this.MaxTransactSize = MaxTransactSize;
        this.MaxReadSize = MaxReadSize;
        this.MaxWriteSize = MaxWriteSize;
        this.UsePreauthentication = UsePreauthentication;
        this.Cipher = Cipher;
    }

    public void Deconstruct(
        out SmbDialect Dialect,
        out bool RequireSigning,
        out uint Capabilities,
        out uint MaxTransactSize,
        out uint MaxReadSize,
        out uint MaxWriteSize,
        out bool UsePreauthentication,
        out SmbCipherAlgorithm? Cipher)
    {
        Dialect = this.Dialect;
        RequireSigning = this.RequireSigning;
        Capabilities = this.Capabilities;
        MaxTransactSize = this.MaxTransactSize;
        MaxReadSize = this.MaxReadSize;
        MaxWriteSize = this.MaxWriteSize;
        UsePreauthentication = this.UsePreauthentication;
        Cipher = this.Cipher;
    }
}
