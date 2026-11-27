using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Net;

namespace Smb.Kerberos;

public enum SpnegoState
{
    AcceptCompleted = 0,
    AcceptIncomplete = 1,
    Reject = 2,
    RequestMic = 3
}

[Flags]
public enum GssContextFlags : uint
{
    Delegation = 1,
    Mutual = 2,
    Replay = 4,
    Sequence = 8,
    Confidentiality = 16,
    Integrity = 32,
    Anonymous = 64,
    ProtectionReady = 128,
    Transferable = 256
}

public sealed record SpnegoInitialToken : IGssContextToken
{
    public IReadOnlyList<string> Mechanisms { get; init; }
    public byte[]? MechanismToken { get; init; }

    public byte[]? RequestFlags { get; init; }
    public int UnusedRequestFlagBits { get; init; }
    public byte[]? MechanismListMic { get; init; }

    public SpnegoInitialToken(IReadOnlyList<string> Mechanisms, byte[]? MechanismToken)
    {
        this.Mechanisms = Mechanisms;
        this.MechanismToken = MechanismToken;
    }

    public void Deconstruct(out IReadOnlyList<string> Mechanisms, out byte[]? MechanismToken)
    {
        Mechanisms = this.Mechanisms;
        MechanismToken = this.MechanismToken;
    }

    public static SpnegoInitialToken FromKerberos(KerberosMechanismToken token)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (token.Request is null)
            throw new ArgumentException("SPNEGO initiation requires a Kerberos application request.", nameof(token));
        return new SpnegoInitialToken([Spnego.KerberosOid], token.Encode());
    }

    public static SpnegoInitialToken Decode(ReadOnlyMemory<byte> encoding)
    {
        var reader = new AsnReader(encoding, AsnEncodingRules.DER);
        if (reader.PeekTag().HasSameClassAndValue(KerberosAsn.Application(0)))
            return Spnego.Decode(encoding).Initial ?? throw new AsnContentException("Expected SPNEGO initial token.");
        var token = Read(reader);
        reader.ThrowIfNotEmpty();
        return token;
    }

    public GssContextResult Verify(KerberosService? service = null, IPAddress? clientAddress = null)
    {
        if (!Mechanisms.Any(Spnego.IsKerberosMechanism))
            return new GssContextResult(GssStatus.BadMechanism, "No supported mechanism was offered.");
        return Spnego.VerifyMechanismToken(MechanismToken, service, clientAddress);
    }

    public byte[] Encode(bool includeGssHeader = true)
    {
        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(KerberosAsn.Context(0)))
        using (writer.PushSequence())
        {
            using (writer.PushSequence(KerberosAsn.Context(0)))
            using (writer.PushSequence())
                foreach (var oid in Mechanisms)
                    writer.WriteObjectIdentifier(oid);
            if (RequestFlags is not null)
                KerberosAsn.Write(writer, 1, field => field.WriteBitString(RequestFlags, UnusedRequestFlagBits));
            if (MechanismToken is { Length: > 0 })
                KerberosAsn.WriteOctets(writer, 2, MechanismToken);
            if (MechanismListMic is { Length: > 0 })
                KerberosAsn.WriteOctets(writer, 3, MechanismListMic);
        }

        var encoded = writer.Encode();
        return includeGssHeader ? Spnego.Wrap(Spnego.SpnegoOid, encoded) : encoded;
    }

    internal static SpnegoInitialToken Read(AsnReader body)
    {
        var choice = KerberosAsn.ReadField(body, 0);
        var reader = choice.ReadSequence();
        choice.ThrowIfNotEmpty();
        var mechanisms = KerberosAsn.Read(reader, 0, field =>
        {
            var result = new List<string>();
            var list = field.ReadSequence();
            while (list.HasData)
                result.Add(list.ReadObjectIdentifier());
            return result.AsReadOnly();
        });
        var unusedBits = 0;
        var flags = KerberosAsn.HasField(reader, 1)
            ? KerberosAsn.Read(reader, 1, field => field.ReadBitString(out unusedBits)) : null;
        var token = KerberosAsn.HasField(reader, 2) ? KerberosAsn.ReadOctets(reader, 2) : null;
        var mic = KerberosAsn.HasField(reader, 3) ? KerberosAsn.ReadOctets(reader, 3) : null;
        reader.ThrowIfNotEmpty();
        return new SpnegoInitialToken(mechanisms, token) { RequestFlags = flags, UnusedRequestFlagBits = unusedBits, MechanismListMic = mic };
    }

    byte[] IGssContextToken.Encode() => Encode();
    IGssContextToken IGssContextToken.Decode(ReadOnlyMemory<byte> encoding) => Decode(encoding);
}

public sealed record SpnegoResponseToken : IGssContextToken
{
    public SpnegoState State { get; init; }
    public string? SupportedMechanism { get; init; }
    public byte[]? ResponseToken { get; init; }

    public byte[]? MechanismListMic { get; init; }

    public SpnegoResponseToken(SpnegoState State, string? SupportedMechanism = null, byte[]? ResponseToken = null)
    {
        this.State = State;
        this.SupportedMechanism = SupportedMechanism;
        this.ResponseToken = ResponseToken;
    }

    public void Deconstruct(out SpnegoState State, out string? SupportedMechanism, out byte[]? ResponseToken)
    {
        State = this.State;
        SupportedMechanism = this.SupportedMechanism;
        ResponseToken = this.ResponseToken;
    }

    public static SpnegoResponseToken Decode(ReadOnlyMemory<byte> encoding)
        => Spnego.Decode(encoding).Response ?? throw new AsnContentException("Expected SPNEGO response token.");

    public GssContextResult Verify(KerberosService? service = null, IPAddress? clientAddress = null)
    {
        if (!Spnego.IsKerberosMechanism(SupportedMechanism))
            return new GssContextResult(GssStatus.BadMechanism, "No supported mechanism was specified.");
        return Spnego.VerifyMechanismToken(ResponseToken, State == SpnegoState.Reject ? null : service, clientAddress);
    }

    public byte[] Encode()
    {
        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(KerberosAsn.Context(1)))
        using (writer.PushSequence())
        {
            KerberosAsn.Write(writer, 0, field => field.WriteEnumeratedValue(State));
            if (SupportedMechanism is not null)
                KerberosAsn.Write(writer, 1, field => field.WriteObjectIdentifier(SupportedMechanism));
            if (ResponseToken is { Length: > 0 })
                KerberosAsn.WriteOctets(writer, 2, ResponseToken);
            if (MechanismListMic is { Length: > 0 })
                KerberosAsn.WriteOctets(writer, 3, MechanismListMic);
        }
        return writer.Encode();
    }

    internal static SpnegoResponseToken Read(AsnReader body)
    {
        var choice = KerberosAsn.ReadField(body, 1);
        var reader = choice.ReadSequence();
        choice.ThrowIfNotEmpty();
        var state = KerberosAsn.Read(reader, 0, static field => field.ReadEnumeratedValue<SpnegoState>());
        var mechanism = KerberosAsn.HasField(reader, 1)
            ? KerberosAsn.Read(reader, 1, static field => field.ReadObjectIdentifier()) : null;
        var token = KerberosAsn.HasField(reader, 2) ? KerberosAsn.ReadOctets(reader, 2) : null;
        var mic = KerberosAsn.HasField(reader, 3) ? KerberosAsn.ReadOctets(reader, 3) : null;
        reader.ThrowIfNotEmpty();
        return new SpnegoResponseToken(state, mechanism, token) { MechanismListMic = mic };
    }

    IGssContextToken IGssContextToken.Decode(ReadOnlyMemory<byte> encoding) => Decode(encoding);
}

public static class Spnego
{
    public const string KerberosOid = "1.2.840.113554.1.2.2";
    public const string MicrosoftKerberosOid = "1.2.840.48018.1.2.2";
    public const string SpnegoOid = "1.3.6.1.5.5.2";
    public const string IakerbOid = "1.3.6.1.5.2.5";

    public const string KerberosApRequestTokenId = "0100";
    public const string KerberosApReplyTokenId = "0200";
    public const string KerberosErrorTokenId = "0300";

    public static (SpnegoInitialToken? Initial, SpnegoResponseToken? Response) Decode(ReadOnlyMemory<byte> encoding)
    {
        AsnReader reader = new AsnReader(encoding, AsnEncodingRules.DER);
        if (reader.PeekTag().HasSameClassAndValue(KerberosAsn.Application(0)))
        {
            var outer = reader.ReadSequence(KerberosAsn.Application(0));
            reader.ThrowIfNotEmpty();
            if (outer.ReadObjectIdentifier() != SpnegoOid)
                throw new AsnContentException("Unexpected SPNEGO mechanism identifier.");
            return ReadNegotiationToken(outer);
        }
        if (!KerberosAsn.HasField(reader, 1))
            throw new AsnContentException("Expected a SPNEGO negotiation token.");
        return ReadNegotiationToken(reader);
    }

    public static (SpnegoInitialToken? Initial, SpnegoResponseToken? Response) DecodeNegotiationToken(ReadOnlyMemory<byte> encoding)
        => ReadNegotiationToken(new AsnReader(encoding, AsnEncodingRules.DER));

    public static ApplicationRequest DecodeKerberosRequest(ReadOnlyMemory<byte> encoding)
        => KerberosMechanismToken.Decode(encoding).Request
            ?? throw new AsnContentException("Expected a Kerberos GSS application request.");

    public static byte[] EncodeKerberosRequest(ApplicationRequest request)
        => new KerberosMechanismToken(request).Encode();

    public static KerberosChecksum AuthenticatorChecksum(GssContextFlags flags)
    {
        var checksum = new byte[flags.HasFlag(GssContextFlags.Delegation) ? 28 : 24];
        BinaryPrimitives.WriteUInt32LittleEndian(checksum, 16);
        BinaryPrimitives.WriteUInt32LittleEndian(checksum.AsSpan(20), (uint)flags);
        return new KerberosChecksum(32771, checksum);
    }

    internal static bool IsKerberosMechanism(string? oid) => oid is KerberosOid or MicrosoftKerberosOid;

    internal static GssContextResult VerifyMechanismToken(byte[]? token, KerberosService? service, IPAddress? clientAddress)
    {
        if (token is not { Length: > 0 })
            return new GssContextResult(GssStatus.ContinueNeeded);
        try { return KerberosMechanismToken.Decode(token).Verify(service, clientAddress); }
        catch (Exception exception) when (exception is AsnContentException or KerberosException or OverflowException)
        {
            return new GssContextResult(GssStatus.DefectiveToken, exception.Message);
        }
    }

    internal static byte[] Wrap(string oid, ReadOnlySpan<byte> token)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteObjectIdentifier(oid);
        var contents = new byte[checked(writer.GetEncodedLength() + token.Length)];
        writer.Encode(contents);
        token.CopyTo(contents.AsSpan(writer.GetEncodedLength()));
        return KerberosAsn.Wrap(0x60, contents);
    }

    private static (SpnegoInitialToken? Initial, SpnegoResponseToken? Response) ReadNegotiationToken(AsnReader reader)
    {
        if (KerberosAsn.HasField(reader, 0))
        {
            var initial = SpnegoInitialToken.Read(reader);
            reader.ThrowIfNotEmpty();
            return (initial, null);
        }
        if (KerberosAsn.HasField(reader, 1))
        {
            var response = SpnegoResponseToken.Read(reader);
            reader.ThrowIfNotEmpty();
            return (null, response);
        }
        throw new AsnContentException("Unknown SPNEGO negotiation token type.");
    }
}

public sealed class SpnegoToken : IGssContextToken
{
    public SpnegoInitialToken? Initial { get; }
    public SpnegoResponseToken? Response { get; }

    public SpnegoToken(SpnegoInitialToken initial)
        => Initial = initial ?? throw new ArgumentNullException(nameof(initial));

    public SpnegoToken(SpnegoResponseToken response)
        => Response = response ?? throw new ArgumentNullException(nameof(response));

    public static SpnegoToken Decode(ReadOnlyMemory<byte> encoding)
    {
        var (initial, response) = Spnego.Decode(encoding);
        return initial is not null ? new SpnegoToken(initial) : new SpnegoToken(response!);
    }

    public byte[] Encode() => Initial?.Encode() ?? Response!.Encode();

    public GssContextResult Verify(KerberosService? service = null, IPAddress? clientAddress = null)
        => Initial?.Verify(service, clientAddress) ?? Response!.Verify(service, clientAddress);

    IGssContextToken IGssContextToken.Decode(ReadOnlyMemory<byte> encoding) => Decode(encoding);
}

public sealed class KerberosMechanismToken : IGssContextToken
{
    private static readonly byte[] ApRequestId = Convert.FromHexString(Spnego.KerberosApRequestTokenId);
    private static readonly byte[] ApReplyId = Convert.FromHexString(Spnego.KerberosApReplyTokenId);
    private static readonly byte[] ErrorId = Convert.FromHexString(Spnego.KerberosErrorTokenId);

    public string Oid => Spnego.KerberosOid;
    public ApplicationRequest? Request { get; }
    public ApplicationReply? Reply { get; }
    public KerberosErrorMessage? Error { get; }

    public KerberosMechanismToken(ApplicationRequest request) => Request = request ?? throw new ArgumentNullException(nameof(request));
    public KerberosMechanismToken(ApplicationReply reply) => Reply = reply ?? throw new ArgumentNullException(nameof(reply));
    public KerberosMechanismToken(KerberosErrorMessage error) => Error = error ?? throw new ArgumentNullException(nameof(error));

    public static KerberosMechanismToken Decode(ReadOnlyMemory<byte> encoding)
    {
        AsnReader reader = new AsnReader(encoding, AsnEncodingRules.DER);
        var outer = reader.ReadSequence(KerberosAsn.Application(0));
        reader.ThrowIfNotEmpty();
        if (outer.ReadObjectIdentifier() != Spnego.KerberosOid)
            throw new AsnContentException("Unexpected Kerberos GSS mechanism identifier.");
        var id = outer.ReadEncodedValue().Span;
        if (id.Length != 2 || id[1] != 0)
            throw new AsnContentException("Invalid Kerberos GSS token identifier.");

        var data = outer.ReadEncodedValue();
        outer.ThrowIfNotEmpty();
        if (id.SequenceEqual(ApRequestId))
            return new KerberosMechanismToken(ApplicationRequest.Decode(data));
        if (id.SequenceEqual(ApReplyId))
            return new KerberosMechanismToken(ApplicationReply.Decode(data));
        if (id.SequenceEqual(ErrorId))
            return new KerberosMechanismToken(KerberosErrorMessage.Decode(data));
        throw new AsnContentException("Unsupported Kerberos GSS token identifier.");
    }

    public byte[] Encode()
    {
        if (Request is not null)
            return Spnego.Wrap(Spnego.KerberosOid, [.. ApRequestId, .. Request.Encode()]);
        if (Reply is not null)
            return Spnego.Wrap(Spnego.KerberosOid, [.. ApReplyId, .. Reply.Encode()]);
        return Spnego.Wrap(Spnego.KerberosOid, [.. ErrorId, .. Error!.Encode()]);
    }

    public GssContextResult Verify(KerberosService? service = null, IPAddress? clientAddress = null)
    {
        if (Error is not null)
            return new GssContextResult(GssStatus.Unavailable) { ProtocolError = Error };
        if (Reply is not null)
            return new GssContextResult(GssStatus.Failure, "Kerberos AP-REP verification is unavailable.");
        if (service is null)
            return new GssContextResult(GssStatus.NoCredentials, "A Kerberos acceptor is required to verify the application request.");
        try { return new GssContextResult(GssStatus.Complete) { Context = service.Verify(Request!, clientAddress) }; }
        catch (KerberosException exception)
        {
            return new GssContextResult(GssStatus.DefectiveToken, exception.Message) { ProtocolError = exception.ProtocolError };
        }
    }

    IGssContextToken IGssContextToken.Decode(ReadOnlyMemory<byte> encoding) => Decode(encoding);
}
