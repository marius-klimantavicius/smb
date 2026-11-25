using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Smb.Kerberos;
using static Smb.Kerberos.KerberosIana.KeyUsage;

internal static class PasswordChangeRejectionTests
{
    private const string Realm = "KPASSWD.TEST";
    private const string Username = "alice";
    private const string Password = "synthetic-original-password";
    private const EncryptionType Enctype = EncryptionType.Aes128CtsHmacSha1;

    internal static async Task RunAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        string endpoint = server.Client.LocalEndPoint!.ToString()!;
        var configuration = new KerberosConfiguration
        {
            Defaults = new() { DefaultRealm = Realm, UdpPreferenceLimit = 32700 },
            Realms = [new(Realm) { Kdcs = [endpoint], PasswordServers = [endpoint] }]
        };
        using var client = KerberosClient.WithPassword(Username, Realm, Password, configuration,
            new() { AutoRenewTickets = false });
        byte[] message = [.. "Password rejected by policy"u8, 0, 0xe9, 0xc3, 0xa9];

        await Task.WhenAll(ServeAsync(server, message, deadline.Token), VerifyAsync(client, message, deadline.Token));
    }

    private static async Task VerifyAsync(KerberosClient client, byte[] message, CancellationToken token)
    {
        try
        {
            await client.ChangePasswordAsync("short", token);
            throw new InvalidOperationException("Expected an authenticated password-change rejection.");
        }
        catch (KerberosPasswordChangeException error)
        {
            const string expectedText = "Password rejected by policy\0\uFFFDé";
            if (error.Result.Status != PasswordChangeStatus.SoftError || error.Result.Message != expectedText ||
                !error.Result.MessageBytes.Span.SequenceEqual(message) ||
                !error.Message.Contains("status 4", StringComparison.Ordinal) ||
                !error.Message.Contains(expectedText, StringComparison.Ordinal))
                throw new InvalidOperationException("The password-change exception lost the server's status or result.", error);
        }

        await client.LoginAsync(token);
        if (client.GetSessionTimes(Realm) is null)
            throw new InvalidOperationException("The original client did not acquire a TGT after password rejection.");
    }

    private static async Task ServeAsync(UdpClient server, byte[] message, CancellationToken token)
    {
        var sessionKey = new EncryptionKey(Enctype, "0123456789abcdef"u8.ToArray());
        await ReplyToAsRequestAsync(server, "kadmin/changepw", sessionKey, token);

        UdpReceiveResult datagram = await server.ReceiveAsync(token);
        ApplicationRequest request = PasswordChangeRequest.Decode(datagram.Buffer).Application;
        var authenticator = KerberosAuthenticator.Decode(
            KerberosCryptography.Decrypt(request.Authenticator, sessionKey, AP_REQ_AUTHENTICATOR));
        var application = new ApplicationReplyPart(authenticator.Time, authenticator.Microseconds);
        byte[] apRep = new ApplicationReply(5,
            KerberosCryptography.Encrypt(application.Encode(), sessionKey, AP_REP_ENCPART)).Encode();
        byte[] result = new byte[2 + message.Length];
        BinaryPrimitives.WriteUInt16BigEndian(result, (ushort)PasswordChangeStatus.SoftError);
        message.CopyTo(result, 2);
        var body = new ProtectedMessageBody(result, HostAddress.FromIpAddress(IPAddress.Loopback));
        byte[] encrypted = KerberosPrivateMessage.Encrypt(body, authenticator.Subkey!).Encode();
        byte[] reply = [0, 0, 0, 1, 0, 0, .. apRep, .. encrypted];
        BinaryPrimitives.WriteUInt16BigEndian(reply, checked((ushort)reply.Length));
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(4), checked((ushort)apRep.Length));
        await server.SendAsync(reply, datagram.RemoteEndPoint, token);

        await ReplyToAsRequestAsync(server, $"krbtgt/{Realm}", sessionKey, token);
    }

    private static async Task ReplyToAsRequestAsync(UdpClient server, string expectedService, EncryptionKey sessionKey,
        CancellationToken token)
    {
        UdpReceiveResult datagram = await server.ReceiveAsync(token);
        KdcRequest request = KdcRequest.Decode(datagram.Buffer);
        if (request.Type != KdcRequestType.Authentication || request.Body.Realm != Realm ||
            request.Body.Client?.ToString() != Username || request.Body.Service?.ToString() != expectedService)
            throw new InvalidOperationException("Unexpected AS request in the password rejection fixture.");

        PrincipalName principal = request.Body.Client;
        PrincipalName service = request.Body.Service;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var part = new KdcReplyPart(sessionKey, request.Body.Nonce, default, now, now.AddHours(1), Realm, service);
        var ticket = new Ticket(5, Realm, service, new(Enctype, 1, [1, 2, 3]));
        EncryptionKey longTermKey = KerberosCryptography.StringToKey(Enctype, Password, principal.GetSalt(Realm));
        var reply = new KdcReply(request.Type, Realm, principal, ticket,
            KerberosCryptography.Encrypt(part.Encode(), longTermKey, AS_REP_ENCPART));
        await server.SendAsync(reply.Encode(), datagram.RemoteEndPoint, token);
    }
}
