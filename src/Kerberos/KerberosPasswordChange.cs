using System.Buffers.Binary;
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

public sealed record PasswordChangeData
{
    public byte[] NewPassword { get; init; }
    public PrincipalName? Target { get; init; }
    public string? Realm { get; init; }

    public PasswordChangeData(byte[] NewPassword, PrincipalName? Target = null, string? Realm = null)
    {
        this.NewPassword = NewPassword;
        this.Target = Target;
        this.Realm = Realm;
    }

    public void Deconstruct(out byte[] NewPassword, out PrincipalName? Target, out string? Realm)
    {
        NewPassword = this.NewPassword;
        Target = this.Target;
        Realm = this.Realm;
    }

    public byte[] Encode() => KerberosAsn.Encode(writer =>
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteOctets(writer, 0, NewPassword);
            if (Target is not null)
                KerberosAsn.Write(writer, 1, Target.Write);
            if (!string.IsNullOrEmpty(Realm))
                KerberosAsn.WriteString(writer, 2, Realm);
        }
    });
}

public enum PasswordChangeRequestEncodeError
{
    None,
    ApplicationRequestTooLarge,
    MessageTooLarge
}

public sealed record PasswordChangeRequest
{
    private const ushort ProtocolVersion = 0xFF80;
    private const int HeaderSize = 6;

    public ApplicationRequest Application { get; init; }
    public KerberosPrivateMessage PrivateMessage { get; init; }

    public PasswordChangeRequest(ApplicationRequest Application, KerberosPrivateMessage PrivateMessage)
    {
        this.Application = Application;
        this.PrivateMessage = PrivateMessage;
    }

    public void Deconstruct(out ApplicationRequest Application, out KerberosPrivateMessage PrivateMessage)
    {
        Application = this.Application;
        PrivateMessage = this.PrivateMessage;
    }

    public static PasswordChangeRequest Decode(ReadOnlyMemory<byte> encoded)
    {
        if (encoded.Length < HeaderSize)
            throw new FormatException("Truncated Kerberos password request header.");
        int size = BinaryPrimitives.ReadUInt16BigEndian(encoded.Span);
        int version = BinaryPrimitives.ReadUInt16BigEndian(encoded.Span[2..]);
        int applicationLength = BinaryPrimitives.ReadUInt16BigEndian(encoded.Span[4..]);
        if (version != ProtocolVersion || size > encoded.Length || size < HeaderSize || applicationLength > size - HeaderSize)
            throw new FormatException("Invalid Kerberos password request header.");
        return new PasswordChangeRequest(ApplicationRequest.Decode(encoded.Slice(HeaderSize, applicationLength)),
            KerberosPrivateMessage.Decode(encoded[(HeaderSize + applicationLength)..size]));
    }

    public byte[] Encode()
    {
        if (TryEncode(out var encoded, out var error))
            return encoded;
        throw new OverflowException(error == PasswordChangeRequestEncodeError.ApplicationRequestTooLarge
            ? "Kerberos password-change AP-REQ length exceeds 65535 bytes."
            : "Kerberos password-change message length exceeds 65535 bytes.");
    }

    /// <summary>Encodes the request and reports which unsigned 16-bit length field overflowed.</summary>
    /// <remarks>
    /// On AP-REQ overflow, <paramref name="encoded"/> contains only the protocol version. On message overflow,
    /// it contains the protocol version, AP-REQ length, AP-REQ, and KRB-PRIV, with the total length omitted.
    /// </remarks>
    public bool TryEncode(out byte[] encoded, out PasswordChangeRequestEncodeError error)
    {
        var app = Application.Encode();
        if (app.Length > ushort.MaxValue)
        {
            encoded = new byte[sizeof(ushort)];
            BinaryPrimitives.WriteUInt16BigEndian(encoded, ProtocolVersion);
            error = PasswordChangeRequestEncodeError.ApplicationRequestTooLarge;
            return false;
        }

        var message = PrivateMessage.Encode();
        var totalLength = HeaderSize + (long)app.Length + message.Length;
        var fits = totalLength <= ushort.MaxValue;
        var versionOffset = fits ? sizeof(ushort) : 0;
        encoded = new byte[checked((int)(totalLength - sizeof(ushort) + versionOffset))];
        if (fits)
            BinaryPrimitives.WriteUInt16BigEndian(encoded, (ushort)totalLength);
        BinaryPrimitives.WriteUInt16BigEndian(encoded.AsSpan(versionOffset), ProtocolVersion);
        BinaryPrimitives.WriteUInt16BigEndian(encoded.AsSpan(versionOffset + 2), (ushort)app.Length);
        var appOffset = versionOffset + 4;
        app.CopyTo(encoded, appOffset);
        message.CopyTo(encoded, appOffset + app.Length);
        error = fits ? PasswordChangeRequestEncodeError.None : PasswordChangeRequestEncodeError.MessageTooLarge;
        return fits;
    }

    /// <summary>Creates a password-change request and the fresh subkey used to decrypt its reply.</summary>
    /// <param name="client">The client principal named by the issued password-change ticket.</param>
    /// <param name="realm">The client realm named by the issued ticket.</param>
    /// <param name="newPassword">The new password, encoded as UTF-8.</param>
    /// <param name="ticket">The caller's issued kadmin/changepw ticket.</param>
    /// <param name="sessionKey">The caller's session key issued with the ticket.</param>
    /// <param name="clock">The clock for the authenticator. Defaults to the system clock.</param>
    /// <remarks>
    /// The caller owns the ticket and session key and must clear the returned reply subkey after use.
    /// The standalone factory follows the pinned Go key size, which produces a 24-byte subkey
    /// for AES-256/SHA-384 and fails when encrypting the private message.
    /// </remarks>
    public static (PasswordChangeRequest Request, EncryptionKey ReplySubkey) Create(PrincipalName client,
        string realm, string newPassword, Ticket ticket, EncryptionKey sessionKey, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(sessionKey);
        var subkeySize = KerberosCryptography.GetProfile(sessionKey.Type).ReportedKeySize;
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(realm);
        ArgumentNullException.ThrowIfNull(ticket);
        var password = Encoding.UTF8.GetBytes(newPassword);
        byte[]? encoded = null;
        EncryptionKey? subkey = null;
        try
        {
            encoded = new PasswordChangeData(password, client, realm).Encode();
            var authenticator = KerberosAuthenticator.Create(realm, client, clock)
                .GenerateSeqNumberAndSubKey((int)sessionKey.Type, subkeySize);
            subkey = authenticator.Subkey!;
            var app = ApplicationRequest.Create(ticket, sessionKey, authenticator);
            var body = new ProtectedMessageBody(encoded, new HostAddress(0, []))
            {
                Timestamp = authenticator.Time, Microseconds = authenticator.Microseconds,
                SequenceNumber = authenticator.SequenceNumber
            };
            var request = new PasswordChangeRequest(app, KerberosPrivateMessage.Encrypt(body, subkey));
            return (request, subkey);
        }
        catch
        {
            if (subkey is not null)
                CryptographicOperations.ZeroMemory(subkey.Value);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (encoded is not null)
                CryptographicOperations.ZeroMemory(encoded);
        }
    }
}

public sealed record PasswordChangeResult
{
    public PasswordChangeStatus Status { get; init; }
    public string Message { get; init; }

    /// <summary>The original result message octets, excluding the status. Empty for a manually constructed result.</summary>
    public ReadOnlyMemory<byte> MessageBytes { get; }

    public PasswordChangeResult(PasswordChangeStatus Status, string Message)
    {
        this.Status = Status;
        this.Message = Message;
    }

    internal PasswordChangeResult(PasswordChangeStatus status, ReadOnlySpan<byte> messageBytes)
        : this(status, Encoding.UTF8.GetString(messageBytes))
    {
        MessageBytes = messageBytes.ToArray();
    }

    public void Deconstruct(out PasswordChangeStatus Status, out string Message)
    {
        Status = this.Status;
        Message = this.Message;
    }

    public bool Equals(PasswordChangeResult? other) => other is not null &&
        Status == other.Status && Message == other.Message;

    public override int GetHashCode() => HashCode.Combine(Status, Message);
}

public sealed record PasswordChangeReply
{
    public ApplicationReply? Application { get; init; }
    public KerberosPrivateMessage? PrivateMessage { get; init; }
    public KerberosErrorMessage? Error { get; init; }

    public int MessageLength { get; private init; }
    public int Version { get; private init; }
    public int APREPLength { get; private init; }

    public PasswordChangeReply(
        ApplicationReply? Application,
        KerberosPrivateMessage? PrivateMessage,
        KerberosErrorMessage? Error)
    {
        this.Application = Application;
        this.PrivateMessage = PrivateMessage;
        this.Error = Error;
    }

    public void Deconstruct(
        out ApplicationReply? Application,
        out KerberosPrivateMessage? PrivateMessage,
        out KerberosErrorMessage? Error)
    {
        Application = this.Application;
        PrivateMessage = this.PrivateMessage;
        Error = this.Error;
    }

    public static PasswordChangeReply Decode(ReadOnlyMemory<byte> encoded)
    {
        if (encoded.Length < 6)
            throw new FormatException("Truncated Kerberos password reply header.");
        int size = BinaryPrimitives.ReadUInt16BigEndian(encoded.Span);
        int version = BinaryPrimitives.ReadUInt16BigEndian(encoded.Span[2..]);
        int appLength = BinaryPrimitives.ReadUInt16BigEndian(encoded.Span[4..]);
        if (version != 1 || size < 6 || size > encoded.Length || appLength > size - 6)
            throw new FormatException("Invalid Kerberos password reply header.");

        ApplicationReply? application = null;
        KerberosPrivateMessage? privateMessage = null;
        KerberosErrorMessage? error = null;
        if (appLength == 0)
            error = KerberosErrorMessage.Decode(encoded[6..size]);
        else
        {
            application = ApplicationReply.Decode(encoded.Slice(6, appLength));
            privateMessage = KerberosPrivateMessage.Decode(encoded[(6 + appLength)..size]);
        }

        return new PasswordChangeReply(application, privateMessage, error)
        {
            MessageLength = size,
            Version = version,
            APREPLength = appLength
        };
    }

    /// <summary>Reads the reply result. A reply subkey is required for an encrypted reply.</summary>
    public PasswordChangeResult ReadResult(EncryptionKey? key = null)
    {
        var data = PrivateMessage?.Decrypt(key ?? throw new ArgumentNullException(nameof(key))).Data
            ?? Error?.Data ?? throw new FormatException("Missing Kerberos password reply data.");
        if (data.Length < 2)
            throw new FormatException("Truncated Kerberos password status.");
        return new PasswordChangeResult((PasswordChangeStatus)BinaryPrimitives.ReadUInt16BigEndian(data), data.AsSpan(2));
    }
}
