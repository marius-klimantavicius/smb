namespace Smb.Kerberos;

public sealed record KerberosCredentialMessage
{
    public int Version { get; init; }
    public IReadOnlyList<Ticket> Tickets { get; init; }
    public EncryptedData EncryptedPart { get; init; }

    public KerberosCredentialMessage(int version, IReadOnlyList<Ticket> tickets, EncryptedData encryptedPart)
    {
        Version = version;
        Tickets = tickets;
        EncryptedPart = encryptedPart;
    }

    public static KerberosCredentialMessage Decode(ReadOnlyMemory<byte> encoded)
    {
        if (encoded.Span.StartsWith(new byte[] { 0x7E }))
            throw KerberosErrorMessage.Decode(encoded).ToException();

        var body = KerberosAsn.ReadApplication(encoded, 22);
        var version = KerberosAsn.ReadInt(body, 0);
        if (KerberosAsn.ReadInt(body, 1) != 22)
            throw new KerberosException(KerberosErrorCode.MessageType, "Expected KRB-CRED.");

        var tickets = KerberosAsn.Read(body, 2, KdcRequestBody.ReadTickets);
        var encrypted = KerberosAsn.Read(body, 3, EncryptedData.Read);
        body.ThrowIfNotEmpty();
        return new KerberosCredentialMessage(version, tickets, encrypted);
    }

    public byte[] Encode() => KerberosAsn.EncodeApplication(22, writer =>
    {
        KerberosAsn.WriteInt(writer, 0, Version);
        KerberosAsn.WriteInt(writer, 1, 22);
        KerberosAsn.Write(writer, 2, field => KdcRequestBody.WriteTickets(field, Tickets));
        KerberosAsn.Write(writer, 3, EncryptedPart.Write);
    });
}
