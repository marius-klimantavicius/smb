using System.Formats.Asn1;

namespace Smb.Authentication;

public static class SpnegoToken
{
    public const string SpnegoOid = "1.3.6.1.5.5.2";
    public const string NtlmOid = "1.3.6.1.4.1.311.2.2.10";
    public const string KerberosOid = "1.2.840.113554.1.2.2";
    public const string MicrosoftKerberosOid = "1.2.840.48018.1.2.2";

    private static readonly Asn1Tag InitialContext = new(TagClass.Application, 0, true);

    public static byte[] EncodeAdvertisement() => EncodeInitial([NtlmOid], null);

    internal static byte[] EncodeInitial(IReadOnlyList<string> mechanisms, byte[]? mechanismToken)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(InitialContext))
        {
            writer.WriteObjectIdentifier(SpnegoOid);
            using (writer.PushSequence(Context(0)))
            using (writer.PushSequence())
            {
                using (writer.PushSequence(Context(0)))
                    WriteMechanisms(writer, mechanisms);
                if (mechanismToken is not null)
                {
                    using (writer.PushSequence(Context(2)))
                        writer.WriteOctetString(mechanismToken);
                }
            }
        }
        return writer.Encode();
    }

    internal static byte[] EncodeResponse(
        SpnegoState state,
        string? mechanism = null,
        byte[]? mechanismToken = null,
        byte[]? mechanismListMic = null)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(Context(1)))
        using (writer.PushSequence())
        {
            using (writer.PushSequence(Context(0)))
                writer.WriteEnumeratedValue(state);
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
        try
        {
            var reader = new AsnReader(token, AsnEncodingRules.BER);
            AsnReader initialContext = reader.ReadSequence(InitialContext);
            reader.ThrowIfNotEmpty();
            if (initialContext.ReadObjectIdentifier() != SpnegoOid)
                throw new AuthenticationException("spnego: unsupported negotiation mechanism");

            AsnReader wrapper = initialContext.ReadSequence(Context(0));
            initialContext.ThrowIfNotEmpty();
            AsnReader initial = wrapper.ReadSequence();
            wrapper.ThrowIfNotEmpty();

            string? firstMechanism = null;
            if (HasContext(initial, 0))
            {
                AsnReader mechanismWrapper = initial.ReadSequence(Context(0));
                AsnReader mechanisms = mechanismWrapper.ReadSequence();
                mechanismWrapper.ThrowIfNotEmpty();
                if (mechanisms.HasData)
                    firstMechanism = mechanisms.ReadObjectIdentifier();
                while (mechanisms.HasData)
                    mechanisms.ReadObjectIdentifier();
            }
            if (HasContext(initial, 1))
            {
                AsnReader requestFlags = initial.ReadSequence(Context(1));
                requestFlags.ReadBitString(out _);
                requestFlags.ThrowIfNotEmpty();
            }

            byte[]? mechanismToken = ReadOptionalOctets(initial, 2);
            if (HasContext(initial, 3))
            {
                AsnReader hintsOrMic = initial.ReadSequence(Context(3));
                hintsOrMic.ReadEncodedValue();
                hintsOrMic.ThrowIfNotEmpty();
            }
            ReadOptionalOctets(initial, 4);
            initial.ThrowIfNotEmpty();
            return (firstMechanism, mechanismToken);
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
                AsnReader initialContext = reader.ReadSequence(InitialContext);
                reader.ThrowIfNotEmpty();
                if (initialContext.ReadObjectIdentifier() != SpnegoOid)
                    throw new AuthenticationException("spnego: unsupported negotiation mechanism");
                reader = initialContext;
            }

            AsnReader wrapper = reader.ReadSequence(Context(1));
            reader.ThrowIfNotEmpty();
            AsnReader response = wrapper.ReadSequence();
            wrapper.ThrowIfNotEmpty();

            SpnegoState? state = null;
            if (HasContext(response, 0))
            {
                AsnReader stateWrapper = response.ReadSequence(Context(0));
                state = stateWrapper.ReadEnumeratedValue<SpnegoState>();
                stateWrapper.ThrowIfNotEmpty();
                if (!Enum.IsDefined(state.Value))
                    throw new AuthenticationException("spnego: invalid negotiation state");
            }
            string? mechanism = null;
            if (HasContext(response, 1))
            {
                AsnReader mechanismWrapper = response.ReadSequence(Context(1));
                mechanism = mechanismWrapper.ReadObjectIdentifier();
                mechanismWrapper.ThrowIfNotEmpty();
            }
            byte[]? mechanismToken = ReadOptionalOctets(response, 2);
            byte[]? mic = ReadOptionalOctets(response, 3);
            response.ThrowIfNotEmpty();
            return new SpnegoResponse(state, mechanism, mechanismToken, mic);
        }
        catch (AsnContentException error)
        {
            throw new AuthenticationException("spnego: invalid response token", error);
        }
    }

    private static Asn1Tag Context(int number) => new(TagClass.ContextSpecific, number, true);

    private static bool HasContext(AsnReader reader, int number) =>
        reader.HasData && reader.PeekTag() == Context(number);

    private static void WriteMechanisms(AsnWriter writer, IReadOnlyList<string> mechanisms)
    {
        using (writer.PushSequence())
        {
            foreach (string mechanism in mechanisms)
                writer.WriteObjectIdentifier(mechanism);
        }
    }

    private static byte[]? ReadOptionalOctets(AsnReader reader, int context)
    {
        if (!HasContext(reader, context))
            return null;
        AsnReader wrapper = reader.ReadSequence(Context(context));
        byte[] value = wrapper.ReadOctetString();
        wrapper.ThrowIfNotEmpty();
        return value;
    }
}

internal enum SpnegoState
{
    AcceptCompleted,
    AcceptIncomplete,
    Reject,
    RequestMic,
}

internal sealed record SpnegoResponse(
    SpnegoState? State,
    string? Mechanism,
    byte[]? Token,
    byte[]? MechanismListMic);
