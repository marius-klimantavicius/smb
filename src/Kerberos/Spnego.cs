using System.Buffers.Binary;
using System.Formats.Asn1;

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

public sealed record SpnegoInitialToken(IReadOnlyList<string> Mechanisms, byte[]? MechanismToken)
{
    public byte[]? RequestFlags { get; init; }
    public int UnusedRequestFlagBits { get; init; }
    public byte[]? MechanismListMic { get; init; }

    public byte[] Encode(bool includeGssHeader = true)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        using (writer.PushSequence(KerberosAsn.Context(0)))
        using (writer.PushSequence())
        {
            using (writer.PushSequence(KerberosAsn.Context(0)))
            using (writer.PushSequence())
                foreach (string oid in Mechanisms)
                    writer.WriteObjectIdentifier(oid);
            if (RequestFlags is not null)
                KerberosAsn.Write(writer, 1, field => field.WriteBitString(RequestFlags, UnusedRequestFlagBits));
            if (MechanismToken is { Length: > 0 })
                KerberosAsn.WriteOctets(writer, 2, MechanismToken);
            if (MechanismListMic is { Length: > 0 })
                KerberosAsn.WriteOctets(writer, 3, MechanismListMic);
        }

        byte[] encoded = writer.Encode();
        return includeGssHeader ? Spnego.Wrap(Spnego.SpnegoOid, encoded) : encoded;
    }

    internal static SpnegoInitialToken Read(AsnReader body)
    {
        AsnReader reader = KerberosAsn.ReadField(body, 0).ReadSequence();
        var mechanisms = KerberosAsn.Read(reader, 0, field =>
        {
            var result = new List<string>();
            AsnReader list = field.ReadSequence();
            while (list.HasData)
                result.Add(list.ReadObjectIdentifier());
            return result.AsReadOnly();
        });
        int unusedBits = 0;
        byte[]? flags = KerberosAsn.HasField(reader, 1)
            ? KerberosAsn.Read(reader, 1, field => field.ReadBitString(out unusedBits)) : null;
        byte[]? token = KerberosAsn.HasField(reader, 2) ? KerberosAsn.ReadOctets(reader, 2) : null;
        byte[]? mic = KerberosAsn.HasField(reader, 3) ? KerberosAsn.ReadOctets(reader, 3) : null;
        reader.ThrowIfNotEmpty();
        return new(mechanisms, token) { RequestFlags = flags, UnusedRequestFlagBits = unusedBits, MechanismListMic = mic };
    }
}

public sealed record SpnegoResponseToken(SpnegoState State, string? SupportedMechanism = null, byte[]? ResponseToken = null)
{
    public byte[]? MechanismListMic { get; init; }

    public byte[] Encode()
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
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
        AsnReader reader = KerberosAsn.ReadField(body, 1).ReadSequence();
        var state = KerberosAsn.Read(reader, 0, static field => field.ReadEnumeratedValue<SpnegoState>());
        string? mechanism = KerberosAsn.HasField(reader, 1)
            ? KerberosAsn.Read(reader, 1, static field => field.ReadObjectIdentifier()) : null;
        byte[]? token = KerberosAsn.HasField(reader, 2) ? KerberosAsn.ReadOctets(reader, 2) : null;
        byte[]? mic = KerberosAsn.HasField(reader, 3) ? KerberosAsn.ReadOctets(reader, 3) : null;
        reader.ThrowIfNotEmpty();
        return new(state, mechanism, token) { MechanismListMic = mic };
    }
}

public static class Spnego
{
    public const string KerberosOid = "1.2.840.113554.1.2.2";
    public const string MicrosoftKerberosOid = "1.2.840.48018.1.2.2";
    public const string SpnegoOid = "1.3.6.1.5.5.2";
    public const string IakerbOid = "1.3.6.1.5.2.5";

    public static (SpnegoInitialToken? Initial, SpnegoResponseToken? Response) Decode(ReadOnlyMemory<byte> encoding)
    {
        AsnReader reader = new(encoding, AsnEncodingRules.DER);
        if (reader.PeekTag().HasSameClassAndValue(KerberosAsn.Application(0)))
        {
            reader = reader.ReadSequence(KerberosAsn.Application(0));
            if (reader.ReadObjectIdentifier() != SpnegoOid)
                throw new AsnContentException("Unexpected SPNEGO mechanism identifier.");
        }
        else if (!KerberosAsn.HasField(reader, 1))
            throw new AsnContentException("Expected a SPNEGO negotiation token.");

        if (KerberosAsn.HasField(reader, 0))
            return (SpnegoInitialToken.Read(reader), null);
        if (KerberosAsn.HasField(reader, 1))
            return (null, SpnegoResponseToken.Read(reader));
        throw new AsnContentException("Unknown SPNEGO negotiation token type.");
    }

    public static ApplicationRequest DecodeKerberosRequest(ReadOnlyMemory<byte> encoding)
    {
        AsnReader reader = new(encoding, AsnEncodingRules.DER);
        AsnReader outer = reader.ReadSequence(KerberosAsn.Application(0));
        if (outer.ReadObjectIdentifier() != KerberosOid || !outer.ReadEncodedValue().Span.SequenceEqual(new byte[] { 1, 0 }))
            throw new AsnContentException("Expected a Kerberos GSS application request.");
        return ApplicationRequest.Decode(outer.ReadEncodedValue());
    }

    public static byte[] EncodeKerberosRequest(ApplicationRequest request)
        => Wrap(KerberosOid, [1, 0, .. request.Encode()]);

    public static KerberosChecksum AuthenticatorChecksum(GssContextFlags flags)
    {
        byte[] checksum = new byte[flags.HasFlag(GssContextFlags.Delegation) ? 28 : 24];
        BinaryPrimitives.WriteUInt32LittleEndian(checksum, 16);
        BinaryPrimitives.WriteUInt32LittleEndian(checksum.AsSpan(20), (uint)flags);
        return new(32771, checksum);
    }

    internal static byte[] Wrap(string oid, ReadOnlySpan<byte> token)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteObjectIdentifier(oid);
        byte[] contents = new byte[checked(writer.GetEncodedLength() + token.Length)];
        writer.Encode(contents);
        token.CopyTo(contents.AsSpan(writer.GetEncodedLength()));
        return KerberosAsn.Wrap(0x60, contents);
    }
}
