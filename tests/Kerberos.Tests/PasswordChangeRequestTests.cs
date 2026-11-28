using System.Buffers.Binary;
using System.Security.Cryptography;
using Smb.Kerberos;

public static class PasswordChangeRequestTests
{
    [Fact]
    public static void MatchesPinnedPasswordChangeRequest()
    {
        var upstream = KerberosTestFixtures.Hex("kpasswd-request");
        var fixture = PasswordChangeRequest.Decode(upstream);
        Require(fixture.TryEncode(out var encoded, out var error) && error == PasswordChangeRequestEncodeError.None &&
            encoded.AsSpan().SequenceEqual(upstream) && fixture.Encode().AsSpan().SequenceEqual(upstream), "Go request round trip");

        var client = new PrincipalName(PrincipalNameType.Principal, "testuser1");
        const string realm = "TEST.GOKRB5";
        const string password = "Disposable-ñ-密!";
        var second = new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var clock = new FixedClock(second.AddTicks(1234567));
        var ticket = fixture.Application.Ticket;
        var originalTicket = ticket.Encode();
        foreach (var (type, size) in new[]
        {
            (EncryptionType.Des3CbcSha1, 24), (EncryptionType.Aes128CtsHmacSha1, 16),
            (EncryptionType.Aes256CtsHmacSha1, 32), (EncryptionType.Aes128CtsHmacSha256, 16),
            (EncryptionType.Rc4Hmac, 16),
        })
        {
            var keyBytes = Enumerable.Range(1, size).Select(value => (byte)value).ToArray();
            var key = new EncryptionKey(type, keyBytes.ToArray());
            var (request, replySubkey) = PasswordChangeRequest.Create(client, realm, password, ticket, key, clock);
            Require(replySubkey.Type == type && replySubkey.Value.Length == size && !ReferenceEquals(key.Value, replySubkey.Value),
                "reply subkey type, length, and separate storage");
            var decoded = PasswordChangeRequest.Decode(request.Encode());
            Require(decoded.Application.Ticket.Encode().AsSpan().SequenceEqual(originalTicket), "issued ticket bytes");
            Require(decoded.Application.Authenticator.KeyVersion == ticket.EncryptedPart.KeyVersion &&
                decoded.PrivateMessage.EncryptedPart.KeyVersion == 1, "key version fields");

            var authenticatorDer = KerberosCryptography.Decrypt(decoded.Application.Authenticator, key,
                KerberosIana.KeyUsage.AP_REQ_AUTHENTICATOR);
            var auth = KerberosAuthenticator.Decode(authenticatorDer);
            var body = decoded.PrivateMessage.Decrypt(replySubkey);
            Require(auth.Client.Matches(client) && auth.Realm == realm && auth.Time == second && auth.Microseconds == 123456 &&
                auth.SequenceNumber is >= 0 and <= 0x3fffffff, "authenticator identity and timestamp");
            Require(auth.Subkey?.Type == type && auth.Subkey.Value.AsSpan().SequenceEqual(replySubkey.Value), "authenticator subkey");
            Require(body.Timestamp == auth.Time && body.Microseconds == auth.Microseconds &&
                body.SequenceNumber.GetValueOrDefault() == auth.SequenceNumber && body.Sender.Type == 0 &&
                body.Sender.Address.Length == 0 && body.Recipient is null, "private message metadata");
            Require(body.Data.AsSpan().SequenceEqual(new PasswordChangeData("Disposable-ñ-密!"u8.ToArray(), client, realm).Encode()),
                "UTF-8 password and target");

            CryptographicOperations.ZeroMemory(authenticatorDer);
            CryptographicOperations.ZeroMemory(auth.Subkey!.Value);
            CryptographicOperations.ZeroMemory(body.Data);
            CryptographicOperations.ZeroMemory(replySubkey.Value);
            Require(key.Value.AsSpan().SequenceEqual(keyBytes) && ticket.Encode().AsSpan().SequenceEqual(originalTicket),
                "caller-supplied storage after clearing the reply subkey");
        }

        VerifySizeLimits(fixture);

        var sha384 = new EncryptionKey(EncryptionType.Aes256CtsHmacSha384, new byte[32]);
        try { PasswordChangeRequest.Create(client, realm, password, ticket, sha384, clock); }
        catch (KerberosException ex) when (ex.Code == KerberosErrorCode.BadIntegrity &&
            ex.Message.Contains("24 bytes", StringComparison.Ordinal)) { return; }
        throw new InvalidOperationException("The pinned Go AES-256/SHA-384 factory fails with a 24-byte subkey.");
    }

    private static void VerifySizeLimits(PasswordChangeRequest fixture)
    {
        var app = fixture.Application.Encode();
        var privateOverhead = PrivateAt(60_000).Encode().Length - 60_000;
        var cipherAtLimit = ushort.MaxValue - 6 - app.Length - privateOverhead;
        var fits = fixture with { PrivateMessage = PrivateAt(cipherAtLimit) };
        Require(fits.TryEncode(out var frame, out var error) && error == PasswordChangeRequestEncodeError.None &&
            frame.Length == ushort.MaxValue && BinaryPrimitives.ReadUInt16BigEndian(frame) == ushort.MaxValue, "maximum frame length");

        var oversized = fixture with { PrivateMessage = PrivateAt(cipherAtLimit + 1) };
        var privateMessage = oversized.PrivateMessage.Encode();
        Require(!oversized.TryEncode(out frame, out error) && error == PasswordChangeRequestEncodeError.MessageTooLarge &&
            BinaryPrimitives.ReadUInt16BigEndian(frame) == 0xFF80 && BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(2)) == app.Length &&
            frame.AsSpan(4, app.Length).SequenceEqual(app) && frame.AsSpan(4 + app.Length).SequenceEqual(privateMessage),
            "partial bytes on message overflow");
        RequireOverflow(oversized, "message length");

        var appOverhead = ApplicationAt(60_000).Encode().Length - 60_000;
        var appCipherAtLimit = ushort.MaxValue - appOverhead;
        var appFits = fixture with { Application = ApplicationAt(appCipherAtLimit) };
        Require(!appFits.TryEncode(out frame, out error) && error == PasswordChangeRequestEncodeError.MessageTooLarge &&
            BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(2)) == ushort.MaxValue, "maximum AP-REQ length");
        var appOversized = oversized with { Application = ApplicationAt(appCipherAtLimit + 1) };
        Require(!appOversized.TryEncode(out frame, out error) && error == PasswordChangeRequestEncodeError.ApplicationRequestTooLarge &&
            frame.AsSpan().SequenceEqual(new byte[] { 0xFF, 0x80 }), "partial bytes and precedence on AP-REQ overflow");
        RequireOverflow(appOversized, "AP-REQ length");

        KerberosPrivateMessage PrivateAt(int size) => fixture.PrivateMessage with
        {
            EncryptedPart = fixture.PrivateMessage.EncryptedPart with { Cipher = new byte[size] },
        };

        ApplicationRequest ApplicationAt(int size) => fixture.Application with
        {
            Authenticator = fixture.Application.Authenticator with { Cipher = new byte[size] },
        };
    }

    private static void RequireOverflow(PasswordChangeRequest request, string field)
    {
        try { request.Encode(); }
        catch (OverflowException ex) when (ex.Message.Contains(field, StringComparison.Ordinal)) { return; }
        throw new InvalidOperationException($"Expected an overflow for {field}.");
    }

    private static void Require(bool expected, string field)
    {
        if (!expected)
            throw new InvalidOperationException($"Unexpected password-change request {field}.");
    }

    private sealed class FixedClock : TimeProvider
    {
        private readonly DateTimeOffset _instant;

        public FixedClock(DateTimeOffset instant)
        {
            _instant = instant;
        }

        public override DateTimeOffset GetUtcNow() => _instant;
    }
}
