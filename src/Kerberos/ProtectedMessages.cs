using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Smb.Kerberos;

public sealed record ProtectedMessageBody
{
    public byte[] Data { get; init; }
    public HostAddress Sender { get; init; }

    public DateTimeOffset? Timestamp { get; init; }
    public int? Microseconds { get; init; }
    public long? SequenceNumber { get; init; }
    public HostAddress? Recipient { get; init; }

    public ProtectedMessageBody(byte[] Data, HostAddress Sender)
    {
        this.Data = Data;
        this.Sender = Sender;
    }

    public void Deconstruct(out byte[] Data, out HostAddress Sender)
    {
        Data = this.Data;
        Sender = this.Sender;
    }

    public static ProtectedMessageBody DecodePrivate(ReadOnlyMemory<byte> encoded)
        => ReadFields(KerberosAsn.ReadApplication(encoded, 28, allowPadding: true));

    public byte[] EncodePrivate() => KerberosAsn.EncodeApplication(28, WriteFields);

    internal static ProtectedMessageBody Read(AsnReader reader) => ReadFields(reader.ReadSequence());

    internal void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
            WriteFields(writer);
    }

    private static ProtectedMessageBody ReadFields(AsnReader reader)
    {
        var data = KerberosAsn.ReadOctets(reader, 0);
        var timestamp = KerberosAsn.ReadOptionalTime(reader, 1);
        int? usec = KerberosAsn.HasField(reader, 2) ? KerberosAsn.ReadInt(reader, 2) : null;
        long? sequence = KerberosAsn.HasField(reader, 3) ? KerberosAsn.ReadLong(reader, 3) : null;
        var sender = KerberosAsn.Read(reader, 4, HostAddress.Read);
        var recipient = KerberosAsn.HasField(reader, 5) ? KerberosAsn.Read(reader, 5, HostAddress.Read) : null;
        reader.ThrowIfNotEmpty();
        return new ProtectedMessageBody(data, sender) { Timestamp = timestamp, Microseconds = usec, SequenceNumber = sequence, Recipient = recipient };
    }

    private void WriteFields(AsnWriter writer)
    {
        KerberosAsn.WriteOctets(writer, 0, Data);
        if (Timestamp is not null)
            KerberosAsn.WriteTime(writer, 1, Timestamp.Value);
        if (Microseconds is int microseconds && microseconds != 0)
            KerberosAsn.WriteInt(writer, 2, microseconds);
        if (SequenceNumber is long sequenceNumber && sequenceNumber != 0)
            KerberosAsn.WriteInt(writer, 3, sequenceNumber);
        KerberosAsn.Write(writer, 4, Sender.Write);
        if (Recipient is not null)
            KerberosAsn.Write(writer, 5, Recipient.Write);
    }
}

public sealed record KerberosPrivateMessage
{
    public int Version { get; init; }
    public EncryptedData EncryptedPart { get; init; }

    public KerberosPrivateMessage(int Version, EncryptedData EncryptedPart)
    {
        this.Version = Version;
        this.EncryptedPart = EncryptedPart;
    }

    public void Deconstruct(out int Version, out EncryptedData EncryptedPart)
    {
        Version = this.Version;
        EncryptedPart = this.EncryptedPart;
    }

    public static KerberosPrivateMessage Decode(ReadOnlyMemory<byte> encoded)
    {
        if (encoded.Span.StartsWith(new byte[] { 0x7E }))
            throw KerberosErrorMessage.Decode(encoded).ToException();
        var body = KerberosAsn.ReadApplication(encoded, 21);
        var version = KerberosAsn.ReadInt(body, 0);
        if (KerberosAsn.ReadInt(body, 1) != 21)
            throw new KerberosException(KerberosErrorCode.MessageType, "Expected KRB-PRIV.");
        var data = KerberosAsn.Read(body, 3, EncryptedData.Read);
        body.ThrowIfNotEmpty();
        return new KerberosPrivateMessage(version, data);
    }

    public byte[] Encode() => KerberosAsn.EncodeApplication(21, writer =>
    {
        KerberosAsn.WriteInt(writer, 0, Version);
        KerberosAsn.WriteInt(writer, 1, 21);
        KerberosAsn.Write(writer, 3, EncryptedPart.Write);
    });

    public static KerberosPrivateMessage Encrypt(ProtectedMessageBody body, EncryptionKey key)
    {
        var encoded = body.EncodePrivate();
        try { return new KerberosPrivateMessage(5, KerberosCryptography.Encrypt(encoded, key, 13, 1)); }
        finally { CryptographicOperations.ZeroMemory(encoded); }
    }

    public ProtectedMessageBody Decrypt(EncryptionKey key)
    {
        var encoded = KerberosCryptography.Decrypt(EncryptedPart, key, 13);
        try { return ProtectedMessageBody.DecodePrivate(encoded); }
        finally { CryptographicOperations.ZeroMemory(encoded); }
    }
}

public sealed record KerberosSafeMessage
{
    public int Version { get; init; }
    public ProtectedMessageBody Body { get; init; }
    public KerberosChecksum Checksum { get; init; }

    public KerberosSafeMessage(int Version, ProtectedMessageBody Body, KerberosChecksum Checksum)
    {
        this.Version = Version;
        this.Body = Body;
        this.Checksum = Checksum;
    }

    public void Deconstruct(out int Version, out ProtectedMessageBody Body, out KerberosChecksum Checksum)
    {
        Version = this.Version;
        Body = this.Body;
        Checksum = this.Checksum;
    }

    public static KerberosSafeMessage Decode(ReadOnlyMemory<byte> encoded)
    {
        if (encoded.Span.StartsWith(new byte[] { 0x7E }))
            throw KerberosErrorMessage.Decode(encoded).ToException();
        var body = KerberosAsn.ReadApplication(encoded, 20);
        var version = KerberosAsn.ReadInt(body, 0);
        if (KerberosAsn.ReadInt(body, 1) != 20)
            throw new KerberosException(KerberosErrorCode.MessageType, "Expected KRB-SAFE.");
        var value = KerberosAsn.Read(body, 2, ProtectedMessageBody.Read);
        var checksum = KerberosAsn.Read(body, 3, KerberosChecksum.Read);
        body.ThrowIfNotEmpty();
        return new KerberosSafeMessage(version, value, checksum);
    }

    public byte[] Encode() => KerberosAsn.EncodeApplication(20, writer =>
    {
        KerberosAsn.WriteInt(writer, 0, Version);
        KerberosAsn.WriteInt(writer, 1, 20);
        KerberosAsn.Write(writer, 2, Body.Write);
        KerberosAsn.Write(writer, 3, Checksum.Write);
    });
}
