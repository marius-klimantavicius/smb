using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Kerberos;

public enum PasswordChangeStatus : ushort
{
    Success = 0,
    Malformed = 1,
    HardError = 2,
    AuthenticationError = 3,
    SoftError = 4,
    AccessDenied = 5,
    BadVersion = 6,
    InitialTicketRequired = 7
}

public sealed record PasswordChangeData(byte[] NewPassword, PrincipalName? Target = null, string? Realm = null)
{
    public byte[] Encode()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            KerberosAsn.WriteOctets(writer, 0, NewPassword);
            if (Target is not null)
                KerberosAsn.Write(writer, 1, Target.Write);
            if (!string.IsNullOrEmpty(Realm))
                KerberosAsn.WriteString(writer, 2, Realm);
        }
        return writer.Encode();
    }
}

public sealed record PasswordChangeRequest(ApplicationRequest Application, KerberosPrivateMessage PrivateMessage)
{
    public static PasswordChangeRequest Decode(ReadOnlyMemory<byte> encoded)
    {
        if (encoded.Length < 6)
            throw new FormatException("Truncated Kerberos password request header.");
        int size = BinaryPrimitives.ReadUInt16BigEndian(encoded.Span);
        int version = BinaryPrimitives.ReadUInt16BigEndian(encoded.Span[2..]);
        int applicationLength = BinaryPrimitives.ReadUInt16BigEndian(encoded.Span[4..]);
        if (version != 0xFF80 || size > encoded.Length || size < 6 || applicationLength > size - 6)
            throw new FormatException("Invalid Kerberos password request header.");
        return new(ApplicationRequest.Decode(encoded.Slice(6, applicationLength)),
            KerberosPrivateMessage.Decode(encoded[(6 + applicationLength)..size]));
    }

    public byte[] Encode()
    {
        byte[] app = Application.Encode();
        byte[] message = PrivateMessage.Encode();
        ushort size = checked((ushort)(6 + app.Length + message.Length));
        byte[] result = new byte[size];
        BinaryPrimitives.WriteUInt16BigEndian(result, size);
        BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(2), 0xFF80);
        BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(4), checked((ushort)app.Length));
        app.CopyTo(result, 6);
        message.CopyTo(result, 6 + app.Length);
        return result;
    }

    internal static PasswordChangeRequest Create(KerberosServiceTicket service,
        KerberosAuthenticator authenticator, string newPassword)
    {
        byte[] password = Encoding.UTF8.GetBytes(newPassword);
        byte[]? encoded = null;
        try
        {
            encoded = new PasswordChangeData(password, service.Client, service.ClientRealm).Encode();
            ApplicationRequest app = ApplicationRequest.Create(service.Ticket, service.SessionKey, authenticator);
            var body = new ProtectedMessageBody(encoded, new HostAddress(0, []))
            {
                Timestamp = authenticator.Time, Microseconds = authenticator.Microseconds,
                SequenceNumber = authenticator.SequenceNumber
            };
            return new(app, KerberosPrivateMessage.Encrypt(body, authenticator.Subkey!));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (encoded is not null)
                CryptographicOperations.ZeroMemory(encoded);
        }
    }
}

public sealed record PasswordChangeResult(PasswordChangeStatus Status, string Message);

public sealed record PasswordChangeReply(ApplicationReply? Application, KerberosPrivateMessage? PrivateMessage, KerberosErrorMessage? Error)
{
    public static PasswordChangeReply Decode(ReadOnlyMemory<byte> encoded)
    {
        if (encoded.Length < 6)
            throw new FormatException("Truncated Kerberos password reply header.");
        int size = BinaryPrimitives.ReadUInt16BigEndian(encoded.Span);
        int version = BinaryPrimitives.ReadUInt16BigEndian(encoded.Span[2..]);
        int appLength = BinaryPrimitives.ReadUInt16BigEndian(encoded.Span[4..]);
        if (version != 1 || size < 6 || size > encoded.Length || appLength > size - 6)
            throw new FormatException("Invalid Kerberos password reply header.");
        if (appLength == 0)
            return new(null, null, KerberosErrorMessage.Decode(encoded[6..size]));
        return new(ApplicationReply.Decode(encoded.Slice(6, appLength)),
            KerberosPrivateMessage.Decode(encoded[(6 + appLength)..size]), null);
    }

    public PasswordChangeResult ReadResult(EncryptionKey key)
    {
        byte[] data = PrivateMessage?.Decrypt(key).Data
            ?? Error?.Data ?? throw new FormatException("Missing Kerberos password reply data.");
        if (data.Length < 2)
            throw new FormatException("Truncated Kerberos password status.");
        return new((PasswordChangeStatus)BinaryPrimitives.ReadUInt16BigEndian(data), Encoding.UTF8.GetString(data.AsSpan(2)));
    }
}
