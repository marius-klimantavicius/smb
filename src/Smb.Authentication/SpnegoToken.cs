using System.Formats.Asn1;

namespace Smb.Authentication;

public static class SpnegoToken
{
    public const string SpnegoOid = "1.3.6.1.5.5.2";
    public const string NtlmOid = "1.3.6.1.4.1.311.2.2.10";
    public const string KerberosOid = "1.2.840.113554.1.2.2";
    public const string MicrosoftKerberosOid = "1.2.840.48018.1.2.2";

    private static readonly Asn1Tag InitialContext = new Asn1Tag(TagClass.Application, 0, true);
    private static ReadOnlySpan<byte> DefaultNegotiationHints =>
    [
        0x30, 0x28, 0xA0, 0x26, 0x1B, 0x24, 0x6E, 0x6F, 0x74, 0x5F, 0x64, 0x65, 0x66, 0x69, 0x6E, 0x65,
        0x64, 0x5F, 0x69, 0x6E, 0x5F, 0x52, 0x46, 0x43, 0x34, 0x31, 0x37, 0x38, 0x40, 0x70, 0x6C, 0x65,
        0x61, 0x73, 0x65, 0x5F, 0x69, 0x67, 0x6E, 0x6F, 0x72, 0x65
    ];

    public static byte[] EncodeAdvertisement() => EncodeInitial([NtlmOid], null);

    public static byte[] EncodeNegTokenInit(IReadOnlyList<string> mechanisms, byte[]? mechanismToken = null) =>
        EncodeInitial(mechanisms, mechanismToken is { Length: > 0 } ? mechanismToken : null);

    public static byte[] EncodeNegTokenInit2(IReadOnlyList<string> mechanisms) =>
        EncodeInitial(new SpnegoInitialToken(mechanisms, NegotiationHints: DefaultNegotiationHints.ToArray()), true);

    public static byte[] EncodeNegTokenInit(SpnegoInitialToken token) => EncodeInitial(token, false);

    public static byte[] EncodeNegTokenInit2(SpnegoInitialToken token) => EncodeInitial(token, true);

    public static byte[] EncodeNegTokenResp(SpnegoState state, string? mechanism = null,
        byte[]? mechanismToken = null, byte[]? mechanismListMic = null) =>
        EncodeResponse(state == SpnegoState.AcceptCompleted ? null : state, mechanism,
            mechanismToken is { Length: > 0 } ? mechanismToken : null,
            mechanismListMic is { Length: > 0 } ? mechanismListMic : null);

    public static SpnegoInitialToken DecodeNegTokenInit(ReadOnlyMemory<byte> token) => DecodeInitialToken(token, false);

    public static SpnegoInitialToken DecodeNegTokenInit2(ReadOnlyMemory<byte> token) => DecodeInitialToken(token, true);

    public static SpnegoResponse DecodeNegTokenResp(ReadOnlyMemory<byte> token) => DecodeResponse(token);

    internal static byte[] EncodeInitial(IReadOnlyList<string> mechanisms, byte[]? mechanismToken) =>
        EncodeInitial(new SpnegoInitialToken(mechanisms, MechanismToken: mechanismToken), false);

    internal static byte[] EncodeResponse(
        SpnegoState? state,
        string? mechanism = null,
        byte[]? mechanismToken = null,
        byte[]? mechanismListMic = null)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(Context(1)))
        using (writer.PushSequence())
        {
            if (state.HasValue)
            {
                using (writer.PushSequence(Context(0)))
                    writer.WriteEnumeratedValue(state.Value);
            }
            if (mechanism is not null)
            {
                using (writer.PushSequence(Context(1)))
                    writer.WriteObjectIdentifier(mechanism);
            }
            if (mechanismToken is not null)
            {
                using (writer.PushSequence(Context(2)))
                    writer.WriteOctetString(mechanismToken);
            }
            if (mechanismListMic is not null)
            {
                using (writer.PushSequence(Context(3)))
                    writer.WriteOctetString(mechanismListMic);
            }
        }
        return writer.Encode();
    }

    internal static byte[] EncodeMechanismList(IReadOnlyList<string> mechanisms)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        WriteMechanisms(writer, mechanisms);
        return writer.Encode();
    }

    internal static (string? Mechanism, byte[]? Token) DecodeInitial(ReadOnlyMemory<byte> token)
    {
        var result = DecodeInitialToken(token, null);
        return (result.Mechanisms.Count > 0 ? result.Mechanisms[0] : null, result.MechanismToken);
    }

    internal static SpnegoInitialToken DecodeInitialToken(ReadOnlyMemory<byte> token, bool? includeHints)
    {
        try
        {
            var reader = new AsnReader(token, AsnEncodingRules.BER);
            var initialContext = reader.ReadSequence(InitialContext);
            reader.ThrowIfNotEmpty();
            if (initialContext.ReadObjectIdentifier() != SpnegoOid)
                throw new AuthenticationException("spnego: unsupported negotiation mechanism");

            var wrapper = initialContext.ReadSequence(Context(0));
            initialContext.ThrowIfNotEmpty();
            var initial = wrapper.ReadSequence();
            wrapper.ThrowIfNotEmpty();

            var mechanismList = new List<string>();
            if (HasContext(initial, 0))
            {
                var mechanismWrapper = initial.ReadSequence(Context(0));
                var mechanisms = mechanismWrapper.ReadSequence();
                mechanismWrapper.ThrowIfNotEmpty();
                while (mechanisms.HasData)
                    mechanismList.Add(mechanisms.ReadObjectIdentifier());
            }

            byte[]? requestFlags = null;
            var unusedFlagBits = 0;
            if (HasContext(initial, 1))
            {
                var flags = initial.ReadSequence(Context(1));
                requestFlags = flags.ReadBitString(out unusedFlagBits);
                flags.ThrowIfNotEmpty();
            }

            var mechanismToken = ReadOptionalOctets(initial, 2);
            byte[]? hints = null;
            byte[]? mic = null;
            if (HasContext(initial, 3))
            {
                var suffix = initial.ReadSequence(Context(3));
                var isMic = includeHints == false || (includeHints is null &&
                    suffix.PeekTag().HasSameClassAndValue(Asn1Tag.PrimitiveOctetString));
                if (isMic)
                    mic = suffix.ReadOctetString();
                else
                    hints = suffix.ReadEncodedValue().ToArray();
                suffix.ThrowIfNotEmpty();
            }
            if (includeHints != false)
                mic = ReadOptionalOctets(initial, 4) ?? mic;
            initial.ThrowIfNotEmpty();
            return new SpnegoInitialToken(mechanismList, requestFlags, unusedFlagBits, mechanismToken, mic, hints);
        }
        catch (AsnContentException error)
        {
            throw new AuthenticationException("spnego: invalid initial token", error);
        }
    }

    internal static SpnegoResponse DecodeResponse(ReadOnlyMemory<byte> token)
    {
        try
        {
            var reader = new AsnReader(token, AsnEncodingRules.BER);
            if (reader.HasData && reader.PeekTag() == InitialContext)
            {
                var initialContext = reader.ReadSequence(InitialContext);
                reader.ThrowIfNotEmpty();
                if (initialContext.ReadObjectIdentifier() != SpnegoOid)
                    throw new AuthenticationException("spnego: unsupported negotiation mechanism");
                reader = initialContext;
            }

            var wrapper = reader.ReadSequence(Context(1));
            reader.ThrowIfNotEmpty();
            var response = wrapper.ReadSequence();
            wrapper.ThrowIfNotEmpty();

            SpnegoState? state = null;
            if (HasContext(response, 0))
            {
                var stateWrapper = response.ReadSequence(Context(0));
                state = stateWrapper.ReadEnumeratedValue<SpnegoState>();
                stateWrapper.ThrowIfNotEmpty();
                if (!Enum.IsDefined(state.Value))
                    throw new AuthenticationException("spnego: invalid negotiation state");
            }
            string? mechanism = null;
            if (HasContext(response, 1))
            {
                var mechanismWrapper = response.ReadSequence(Context(1));
                mechanism = mechanismWrapper.ReadObjectIdentifier();
                mechanismWrapper.ThrowIfNotEmpty();
            }
            var mechanismToken = ReadOptionalOctets(response, 2);
            var mic = ReadOptionalOctets(response, 3);
            response.ThrowIfNotEmpty();
            return new SpnegoResponse(state, mechanism, mechanismToken, mic);
        }
        catch (AsnContentException error)
        {
            throw new AuthenticationException("spnego: invalid response token", error);
        }
    }

    private static byte[] EncodeInitial(SpnegoInitialToken token, bool includeHints)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(InitialContext))
        {
            writer.WriteObjectIdentifier(SpnegoOid);
            using (writer.PushSequence(Context(0)))
            using (writer.PushSequence())
            {
                if (token.Mechanisms.Count != 0)
                {
                    using (writer.PushSequence(Context(0)))
                        WriteMechanisms(writer, token.Mechanisms);
                }
                if (token.RequestFlags is { } flags)
                {
                    using (writer.PushSequence(Context(1)))
                        writer.WriteBitString(flags, token.RequestFlagsUnusedBits);
                }
                WriteOptionalOctets(writer, 2, token.MechanismToken);
                if (includeHints && token.NegotiationHints is { } hints)
                {
                    using (writer.PushSequence(Context(3)))
                        writer.WriteEncodedValue(hints);
                }
                WriteOptionalOctets(writer, includeHints ? 4 : 3, token.MechanismListMic);
            }
        }
        return writer.Encode();
    }

    private static void WriteOptionalOctets(AsnWriter writer, int tag, byte[]? data)
    {
        if (data is null)
            return;
        using (writer.PushSequence(Context(tag)))
            writer.WriteOctetString(data);
    }

    private static Asn1Tag Context(int number) => new Asn1Tag(TagClass.ContextSpecific, number, true);

    private static bool HasContext(AsnReader reader, int number) =>
        reader.HasData && reader.PeekTag() == Context(number);

    private static void WriteMechanisms(AsnWriter writer, IReadOnlyList<string> mechanisms)
    {
        using (writer.PushSequence())
        {
            foreach (var mechanism in mechanisms)
                writer.WriteObjectIdentifier(mechanism);
        }
    }

    private static byte[]? ReadOptionalOctets(AsnReader reader, int context)
    {
        if (!HasContext(reader, context))
            return null;
        var wrapper = reader.ReadSequence(Context(context));
        var value = wrapper.ReadOctetString();
        wrapper.ThrowIfNotEmpty();
        return value;
    }
}

public sealed record SpnegoInitialToken
{
    public IReadOnlyList<string> Mechanisms { get; init; }
    public byte[]? RequestFlags { get; init; }
    public int RequestFlagsUnusedBits { get; init; }
    public byte[]? MechanismToken { get; init; }
    public byte[]? MechanismListMic { get; init; }
    public byte[]? NegotiationHints { get; init; }

    public SpnegoInitialToken(
        IReadOnlyList<string> Mechanisms,
        byte[]? RequestFlags = null,
        int RequestFlagsUnusedBits = 0,
        byte[]? MechanismToken = null,
        byte[]? MechanismListMic = null,
        byte[]? NegotiationHints = null)
    {
        this.Mechanisms = Mechanisms;
        this.RequestFlags = RequestFlags;
        this.RequestFlagsUnusedBits = RequestFlagsUnusedBits;
        this.MechanismToken = MechanismToken;
        this.MechanismListMic = MechanismListMic;
        this.NegotiationHints = NegotiationHints;
    }

    public void Deconstruct(
        out IReadOnlyList<string> Mechanisms,
        out byte[]? RequestFlags,
        out int RequestFlagsUnusedBits,
        out byte[]? MechanismToken,
        out byte[]? MechanismListMic,
        out byte[]? NegotiationHints)
    {
        Mechanisms = this.Mechanisms;
        RequestFlags = this.RequestFlags;
        RequestFlagsUnusedBits = this.RequestFlagsUnusedBits;
        MechanismToken = this.MechanismToken;
        MechanismListMic = this.MechanismListMic;
        NegotiationHints = this.NegotiationHints;
    }
}

public enum SpnegoState
{
    AcceptCompleted,
    AcceptIncomplete,
    Reject,
    RequestMic,
}

public sealed record SpnegoResponse
{
    public SpnegoState? State { get; init; }
    public string? Mechanism { get; init; }
    public byte[]? Token { get; init; }
    public byte[]? MechanismListMic { get; init; }

    public SpnegoResponse(SpnegoState? State, string? Mechanism, byte[]? Token, byte[]? MechanismListMic)
    {
        this.State = State;
        this.Mechanism = Mechanism;
        this.Token = Token;
        this.MechanismListMic = MechanismListMic;
    }

    public void Deconstruct(
        out SpnegoState? State,
        out string? Mechanism,
        out byte[]? Token,
        out byte[]? MechanismListMic)
    {
        State = this.State;
        Mechanism = this.Mechanism;
        Token = this.Token;
        MechanismListMic = this.MechanismListMic;
    }
}
