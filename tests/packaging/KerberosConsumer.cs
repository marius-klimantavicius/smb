#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Formats.Asn1;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Smb.Kerberos;
using static Smb.Kerberos.KerberosIana.KeyUsage;
using static Smb.Kerberos.KerberosIana.PreauthenticationType;

if (args is ["--live-tgs-reply", string configPath, string cachePath, string spn, string oraclePath])
{
    await CheckLiveTgsReplyAsync(configPath, cachePath, spn, oraclePath);
    return 0;
}

if (args is ["--live-keytab-edits", string keytabConfig, string issuedKeytab, string extraKeytab])
{
    await CheckLiveKeytabEditsAsync(keytabConfig, issuedKeytab, extraKeytab);
    return 0;
}

Bytes([0xFF], KerberosAsn.MarshalLengthBytes(-1));
bool is32Bit = IntPtr.Size == sizeof(int);
if (is32Bit)
{
    Bytes([0x83, 0xFF, 0xFF, 0xFF], KerberosAsn.MarshalLengthBytes((1L << 24) - 1));
    Throws<ArgumentOutOfRangeException>(() => KerberosAsn.MarshalLengthBytes(1L << 24));
    Throws<ArgumentOutOfRangeException>(() => KerberosAsn.MarshalLengthBytes(1L << 32));
}
else
{
    Bytes([0x85, 1, 0, 0, 0, 0], KerberosAsn.MarshalLengthBytes(1L << 32));
}
Throws<ArgumentOutOfRangeException>(() => KerberosAsn.MarshalLengthBytes(1L << 56));
Throws<AsnContentException>(() => KerberosAsn.GetLengthFromAsn([0x30, 0x82, 1]));
byte[] highTag = KerberosAsn.AddApplicationTag([2, 1, 1], 31);
if (KerberosAsn.GetLengthFromAsn([0x30, 3, 2, 1, 1]) != 3 ||
    KerberosAsn.GetLengthFromAsn([0x30, 0x85, 1, 0, 0, 0, 0]) != (is32Bit ? 0 : 1L << 32) ||
    KerberosAsn.GetLengthFromAsn(highTag) != 31 || KerberosAsn.ReadLength(highTag) != (3, 1))
    throw new InvalidOperationException("Unexpected ASN.1 length result from the Kerberos package.");

var service = new KerberosService(new Keytab());
var config = KerberosConfiguration.Parse("[libdefaults]\n default_realm = PORT.TEST");
using var client = KerberosClient.WithPassword("user", "PORT.TEST", "fixture", config);

var key = new EncryptionKey(EncryptionType.Aes128CtsHmacSha1,
    Convert.FromHexString("14F9BDE6B50EC508201A97F74C4E5BD3"));
var editableKeytab = new Keytab();
var keytabView = editableKeytab.Entries;
editableKeytab.MutableEntries.Add(new(new(PrincipalNameType.Principal, "svc/node"), "A",
    DateTimeOffset.UnixEpoch, 1, 1, key));
editableKeytab.MutableEntries[0] = keytabView[0] with { Realm = "B" };
KeytabEntry savedEntry = Keytab.Decode(editableKeytab.Encode()).Entries.Single();
if (savedEntry.QualifiedPrincipalName != "svc/node@B" || savedEntry.PrincipalComponentCount != 2 ||
    editableKeytab.GetEncryptionKey(savedEntry.Principal, "B", 1, key.Type).KeyVersion != 1)
    throw new InvalidOperationException("Keytab metadata edits were not visible to lookup and encoding.");
byte[] micPayload = Convert.FromHexString("DEADBEEF");
byte[] wrapPayload = Convert.FromHexString("01010000");
var mic = GssMicToken.Decode(Convert.FromHexString("040400FFFFFFFFFF00000000000000009649CA09D2F1BC51FF6E5CA3"), false);
var wrap = GssWrapToken.Decode(Convert.FromHexString("050400FF000C000000000000000000000101000079A033510B6F127212242B97"), false);

foreach (IGssMechanism mechanism in new IGssMechanism[]
    { new SpnegoMechanism(service), new SpnegoMechanism(client, "HTTP/host.port.test"), new ContextOnlyMechanism() })
{
    Throws<NotSupportedException>(() => mechanism.GetMic(micPayload));
    Throws<NotSupportedException>(() => mechanism.VerifyMic(micPayload, mic));
    Throws<NotSupportedException>(() => mechanism.Wrap(wrapPayload));
    Throws<NotSupportedException>(() => mechanism.Unwrap(wrap));
}

IGssMechanism integrity = new FixtureMechanism(key);
Bytes(mic.Encode(), integrity.GetMic(micPayload).Encode());
Bytes(wrap.Encode(), integrity.Wrap(wrapPayload).Encode());
Bytes(wrapPayload, integrity.Unwrap(wrap));
if (!integrity.VerifyMic(micPayload, mic) || integrity.VerifyMic(wrapPayload, mic))
    throw new InvalidOperationException("Unexpected external MIC verification result.");
Throws<KerberosException>(() => integrity.Unwrap(wrap with { Payload = micPayload }),
    error => error.Code == KerberosErrorCode.BadIntegrity);

IGssContextToken contextOnly = new ContextOnlyToken();
Throws<NotSupportedException>(() => contextOnly.Decode(ReadOnlyMemory<byte>.Empty));
IGssContextToken external = new ExternalToken([1]);
Bytes([2, 3], external.Decode(new byte[] { 2, 3 }).Encode());
Bytes([1], external.Encode());

IGssContextToken response = new SpnegoToken(new SpnegoResponseToken(SpnegoState.AcceptIncomplete, Spnego.KerberosOid));
byte[] encoded = response.Encode();
if (response.Decode(encoded) is not SpnegoToken { Response.State: SpnegoState.AcceptIncomplete } decoded)
    throw new InvalidOperationException("Unexpected SPNEGO context token format.");
Bytes(encoded, decoded.Encode());
Throws<AsnContentException>(() => response.Decode(encoded.AsMemory(0, 1)));

const string tokenIds = Spnego.KerberosApRequestTokenId + Spnego.KerberosApReplyTokenId + Spnego.KerberosErrorTokenId;
if (!string.Equals(tokenIds, "010002000300", StringComparison.Ordinal))
    throw new InvalidOperationException("Unexpected Kerberos mechanism token identifiers.");

CheckCryptoPrimitives();
CheckRfc3961Derivation();
CheckRfc8009StringToKey(args[0]);
CheckCommonChecksum();
CheckFlagBatches(args[0]);
CheckKeyGeneration(args[0]);
CheckPasswordKeys(args[0]);
CheckProfileSalts(args[0]);
CheckProfileHashFactory();
CheckStandaloneProtocolCodecs(args[0]);
await CheckConfigurationListsAsync(args[0]);
await CheckClientConfigAsync(args[0]);
await CheckHttpTransportAsync(client);
await CheckHttpRedirectCallbackAsync(client);
return await CheckMetadataAndLogging(args[0]);

static void CheckStandaloneProtocolCodecs(string fixtures)
{
    var time = new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero);
    var flags = new KerberosFlags([0x80, 0, 0, 0, 8], 37);
    var key = new EncryptionKey((EncryptionType)(-123), [0, 0xff]);
    var service = new PrincipalName(PrincipalNameType.ServiceInstance, "HTTP/host.port.test");
    const string realm = "PORT.TEST";
    var first = new HostAddress(2, [192, 0, 2, 1]);
    HostAddress[] populated = [first, new(20, [0, 0xff]), first];
    foreach (string line in File.ReadLines(Path.Combine(fixtures, "standalone-protocol-codecs.txt")).Where(line => !line.StartsWith('#')))
    {
        string[] row = line.Split('\t');
        string state = row[1];
        byte[] der = Convert.FromHexString(row[2]);
        HostAddress[]? addresses = state switch { "empty" => [], "addresses-only" or "populated" => populated, _ => null };
        switch (row[0])
        {
            case "ticket-part":
                var ticket = KerberosTicketPartMetadata.Decode(der);
                bool hasOptionalTimes = state == "populated";
                bool hasAuthorization = state is "empty" or "authorization-only" or "populated";
                int[] types = state is "authorization-only" or "populated" ? [1, -7, 1] : [];
                if (ticket.Flags != flags || ticket.KeyType != key.Type || ticket.ClientRealm != realm ||
                    ticket.Client.Type != PrincipalNameType.Principal || !ticket.Client.Components.SequenceEqual(new[] { "alice", "" }) ||
                    ticket.Transited.Type != -1 || ticket.AuthTime != time || ticket.EndTime != time.AddHours(1) ||
                    ticket.EncodedStartTime != (hasOptionalTimes ? time.AddSeconds(1) : null) ||
                    ticket.StartTime != (hasOptionalTimes ? time.AddSeconds(1) : time) ||
                    ticket.RenewUntil != (hasOptionalTimes ? time.AddHours(2) : null) ||
                    ticket.HasAuthorizationData != hasAuthorization || !ticket.AuthorizationDataTypes.SequenceEqual(types))
                    throw new InvalidOperationException($"Unexpected standalone ticket metadata for {state}.");
                Array.Clear(der);
                Bytes([0, 0xff, 0x80], ticket.Transited.Contents);
                CheckAddresses(ticket.HasAddresses, ticket.Addresses);
                break;
            case "kdc-request-body":
                var body = new KdcRequestBody(realm, time.AddHours(1), 42, [EncryptionType.Aes128CtsHmacSha1])
                {
                    Options = flags, Addresses = addresses
                };
                Bytes(der, body.Encode());
                var decodedBody = KdcRequestBody.Decode(der);
                CheckAddresses(decodedBody.HasAddresses, decodedBody.Addresses);
                Bytes(der, decodedBody.Encode());
                foreach (KdcRequestType kind in new[] { KdcRequestType.Authentication, KdcRequestType.TicketGranting })
                {
                    var request = KdcRequest.Decode(new KdcRequest(kind, body).Encode());
                    CheckAddresses(request.Body.HasAddresses, request.Body.Addresses);
                    Bytes(der, request.Body.Encode());
                }
                break;
            case "kdc-reply-part":
                var reply = new KdcReplyPart(key, 42, flags, time, time.AddHours(1), realm, service) { Addresses = addresses };
                Bytes(der, reply.Encode());
                var decodedReply = KdcReplyPart.Decode(der);
                CheckAddresses(decodedReply.HasAddresses, decodedReply.Addresses);
                Bytes(der, decodedReply.Encode());
                break;
            default:
                throw new InvalidOperationException($"Unexpected standalone protocol vector {row[0]}.");
        }

        void CheckAddresses(bool present, IReadOnlyList<HostAddress> actual)
        {
            if (present != (addresses is not null) || actual.Count != (addresses?.Length ?? 0) ||
                (addresses is not null && !actual.Zip(addresses).All(pair => pair.First.Matches(pair.Second))))
                throw new InvalidOperationException($"Unexpected address sequence for {row[0]} {state}.");
        }
    }
}

static async Task CheckHttpTransportAsync(KerberosClient kerberos)
{
    const string header = "X-Package-Transport";
    using var port = new TcpListener(IPAddress.Loopback, 0);
    port.Start();
    Uri uri = new($"http://127.0.0.1:{((IPEndPoint)port.LocalEndpoint).Port}/");
    port.Stop();
    using var listener = new HttpListener();
    listener.Prefixes.Add(uri.AbsoluteUri);
    listener.Start();
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));

    foreach (bool supplyClient in new[] { false, true })
    {
        using var supplied = supplyClient ? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) : null;
        TimeSpan initialTimeout = TimeSpan.FromSeconds(5);
        if (supplied is not null)
        {
            supplied.Timeout = initialTimeout;
            supplied.DefaultRequestHeaders.Add(header, "supplied");
        }

        using var wrapper = new KerberosHttpClient(kerberos, http: supplied);
        HttpClient transport = wrapper.HttpClient;
        if (supplied is null && transport.Timeout != Timeout.InfiniteTimeSpan)
            throw new InvalidOperationException("An HTTP client created by the wrapper must default to an unlimited timeout.");
        if (!ReferenceEquals(transport, wrapper.HttpClient) || (supplied is not null &&
            (!ReferenceEquals(transport, supplied) || transport.Timeout != initialTimeout ||
                transport.DefaultRequestHeaders.GetValues(header).Single() != "supplied")))
            throw new InvalidOperationException("The wrapper must expose its actual HTTP client and its settings.");

        TimeSpan timeout = TimeSpan.FromSeconds(2);
        transport.Timeout = timeout;
        transport.DefaultRequestHeaders.Remove(header);
        transport.DefaultRequestHeaders.Add(header, "configured");
        if (transport.Timeout != timeout || transport.DefaultRequestHeaders.GetValues(header).Single() != "configured")
            throw new InvalidOperationException("The wrapper's HTTP client must expose updated settings.");

        await CheckHeaderAsync(wrapper.GetAsync(uri, deadline.Token), "configured");
        transport.DefaultRequestHeaders.Remove(header);
        transport.DefaultRequestHeaders.Add(header, "updated");
        Task<HttpResponseMessage> send = wrapper.GetAsync(uri, deadline.Token);
        HttpListenerContext stalled = await listener.GetContextAsync().WaitAsync(deadline.Token);
        try
        {
            if (stalled.Request.Headers[header] != "updated")
                throw new InvalidOperationException("The wrapper must send updated default headers.");
            using HttpResponseMessage unexpected = await send;
            throw new InvalidOperationException("The wrapper did not apply the configured HTTP timeout.");
        }
        catch (TaskCanceledException ex) when (ex.InnerException is TimeoutException)
        {
        }
        finally
        {
            stalled.Response.Abort();
        }

        wrapper.Dispose();
        if (supplied is null)
            Throws<ObjectDisposedException>(() => transport.Timeout = initialTimeout);
        else
            await CheckHeaderAsync(supplied.GetAsync(uri, deadline.Token), "updated");
    }

    async Task CheckHeaderAsync(Task<HttpResponseMessage> send, string expected)
    {
        HttpListenerContext context = await listener.GetContextAsync().WaitAsync(deadline.Token);
        using (HttpListenerResponse reply = context.Response)
            reply.ContentLength64 = 0;
        using HttpResponseMessage response = await send;
        if (response.StatusCode != HttpStatusCode.OK || context.Request.Headers[header] != expected)
            throw new InvalidOperationException("Unexpected loopback response or default request header.");
    }
}

static async Task CheckHttpRedirectCallbackAsync(KerberosClient kerberos)
{
    using var port = new TcpListener(IPAddress.Loopback, 0);
    port.Start();
    Uri address = new($"http://127.0.0.1:{((IPEndPoint)port.LocalEndpoint).Port}/");
    port.Stop();
    using var listener = new HttpListener();
    listener.Prefixes.Add(address.AbsoluteUri);
    listener.Start();
    using var guard = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    CancellationToken token = guard.Token;
    var rejected = new InvalidOperationException("application rejected redirect");
    string mode = "return";
    int checks = 0;
    using var client = new KerberosHttpClient(kerberos)
    {
        CheckRedirect = (next, response) =>
        {
            checks++;
            bool first = response.RequestMessage!.RequestUri!.AbsolutePath == "/start";
            if (next.RequestUri!.AbsolutePath != (first ? "/middle" : "/end") ||
                next.Method != (first ? HttpMethod.Post : HttpMethod.Get) ||
                (next.Content is not null) != first)
                throw new InvalidOperationException("Unexpected proposed redirect request.");
            if (first && mode == "allow")
            {
                using var preview = next.Content!;
                using var reader = new StreamReader(preview.ReadAsStream());
                if (reader.ReadToEnd() != "abc")
                    throw new InvalidOperationException("Unexpected redirect preview body.");
            }
            next.Headers.Remove("X-Decision");
            next.Headers.Add("X-Decision", "allowed");
            return mode switch { "return" => false, "throw" => throw rejected, _ => true };
        }
    };

    foreach (string decision in new[] { "return", "throw", "allow" })
    {
        mode = decision;
        Task<HttpResponseMessage> send = client.PostAsync(new(address, "start"), new StringContent("abc"), token);
        await ReplyAsync("/start", 307, "/middle");
        if (decision == "allow")
        {
            await ReplyAsync("/middle", 303, "/end");
            await ReplyAsync("/end", 200, null);
        }
        try
        {
            using HttpResponseMessage response = await send;
            if ((int)response.StatusCode != (decision == "return" ? 307 : 200) ||
                await response.Content.ReadAsStringAsync(token) != (decision == "return" ? "redirect body" : "abc"))
                throw new InvalidOperationException("Unexpected redirect result.");
            if (decision == "throw")
                throw new InvalidOperationException("Expected a callback error.");
        }
        catch (HttpRequestException error) when (decision == "throw" &&
            ReferenceEquals(error.InnerException, rejected) && (int?)error.StatusCode == 307) { }
    }

    for (int i = 0; i < 9; i++)
    {
        mode = i == 7 ? "return" : "allow";
        Task<HttpResponseMessage> send = client.GetAsync(new(address, "middle"), token);
        await ReplyAsync("/middle", 303, "/end");
        if (i < 7)
            await ReplyAsync("/end", 200, null);
        try
        {
            using HttpResponseMessage response = await send;
            if (i == 8 || (int)response.StatusCode != (i == 7 ? 303 : 200))
                throw new InvalidOperationException("Unexpected redirect limit.");
        }
        catch (HttpRequestException error) when (i == 8 && error.StatusCode == HttpStatusCode.SeeOther &&
            error.InnerException is null) { }
    }
    if (checks != 13)
        throw new InvalidOperationException("Expected the callback for every eligible hop.");

    async Task ReplyAsync(string path, int status, string? location)
    {
        var context = await listener.GetContextAsync().WaitAsync(token);
        using var response = context.Response;
        if (context.Request.Url!.AbsolutePath != path ||
            path == "/end" && context.Request.Headers["X-Decision"] != "allowed")
            throw new InvalidOperationException("Unexpected redirected request.");
        using var reader = new StreamReader(context.Request.InputStream);
        string body = await reader.ReadToEndAsync(token);
        if (path == "/end" && context.Request.HttpMethod != "GET")
            throw new InvalidOperationException("Expected a redirected GET.");
        response.StatusCode = status;
        if (location is not null)
            response.RedirectLocation = location;
        byte[] bytes = System.Text.Encoding.UTF8.GetBytes(location is null ? body : "redirect body");
        response.ContentLength64 = bytes.Length;
        await response.OutputStream.WriteAsync(bytes, token);
    }
}

static async Task CheckLiveTgsReplyAsync(string configPath, string cachePath, string spn, string oraclePath)
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
    CancellationToken cancellation = deadline.Token;
    var configuration = KerberosConfiguration.Parse(File.ReadAllText(configPath));
    var cache = Smb.Kerberos.CredentialCache.Load(cachePath);
    string realm = cache.DefaultPrincipal.Realm;
    EncryptionKey sessionKey = cache.GetEntry(new(PrincipalNameType.ServiceInstance, $"krbtgt/{realm}"))?.SessionKey
        ?? throw new InvalidOperationException("Expected a TGT from the disposable MIT realm.");
    using var client = KerberosClient.FromCredentialCache(cache, configuration, new() { AutoRenewTickets = false });
    var principal = new PrincipalName(PrincipalNameType.Principal, spn);
    KdcExchangeResult exchange = await client.GenerateAndExchangeTgsAsync(principal, realm, cancellationToken: cancellation);
    KdcReplyPart part = exchange.Reply.DecryptTgsReplyPart(sessionKey);
    KerberosServiceTicket issued = await client.GetCachedTicketAsync(spn, cancellation)
        ?? throw new InvalidOperationException("The live exchange did not cache a service ticket.");
    byte[] invalidKey = sessionKey.Value.ToArray();
    byte[] clearDer = part.Encode();
    try
    {
        exchange.Reply.VerifyTgsReply(exchange.Request, part, configuration, client.Principal);
        if (!issued.Ticket.Service.Matches(principal) || !part.Service.Matches(principal) ||
            part.ServiceRealm != realm || part.Nonce != exchange.Request.Body.Nonce ||
            issued.SessionKey.Type != part.Key.Type ||
            !CryptographicOperations.FixedTimeEquals(issued.SessionKey.Value, part.Key.Value))
            throw new InvalidOperationException("The decrypted TGS reply differs from the issued service ticket.");

        invalidKey[0] ^= 1;
        Throws<KerberosException>(() => exchange.Reply.DecryptTgsReplyPart(sessionKey with { Value = invalidKey }),
            error => error.Code == KerberosErrorCode.BadIntegrity);

        var start = new ProcessStartInfo(oraclePath) { RedirectStandardInput = true, RedirectStandardOutput = true };
        start.ArgumentList.Add(cachePath);
        using Process oracle = Process.Start(start) ?? throw new InvalidOperationException("Could not start the Go reference.");
        Task<string> output = oracle.StandardOutput.ReadToEndAsync(cancellation);
        await oracle.StandardInput.BaseStream.WriteAsync(exchange.Reply.Encode(), cancellation);
        oracle.StandardInput.Close();
        await oracle.WaitForExitAsync(cancellation);
        string fingerprint = (await output).Trim();
        if (oracle.ExitCode != 0 || fingerprint != Convert.ToHexStringLower(SHA256.HashData(clearDer)))
            throw new InvalidOperationException("The packaged client and pinned Go reference disagreed on the live TGS reply.");

        Console.WriteLine("The NuGet client and pinned Go matched on the MIT TGS reply. Both rejected the wrong session key.");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(clearDer);
        CryptographicOperations.ZeroMemory(invalidKey);
        CryptographicOperations.ZeroMemory(part.Key.Value);
        CryptographicOperations.ZeroMemory(issued.SessionKey.Value);
        CryptographicOperations.ZeroMemory(sessionKey.Value);
    }
}

static async Task CheckLiveKeytabEditsAsync(string configPath, string keytabPath, string extraPath)
{
    const string username = "app-user";
    const string serviceName = "HTTP/host.keytab.test";
    const string otherName = "unused";
    const string extraName = "HTTP/backup.keytab.test";
    const EncryptionType type = EncryptionType.Aes256CtsHmacSha1;
    var configuration = KerberosConfiguration.Parse(File.ReadAllText(configPath));
    string realm = configuration.Defaults.DefaultRealm;
    var keytab = Keytab.Load(keytabPath);
    var view = keytab.Entries;
    var edits = keytab.MutableEntries;

    PrintEntries("issued", view, username, serviceName, otherName);
    KeytabEntry extra = Keytab.Load(extraPath).Entries.Single();
    edits.Add(extra);
    PrintEntries("added", view, username, serviceName, otherName, extraName);
    edits.RemoveAt(edits.Count - 1);
    edits.Insert(0, extra);
    PrintEntries("reordered", view, extraName, username, serviceName, otherName);
    edits.RemoveAt(edits.Count - 1);
    PrintEntries("pruned", view, extraName, username, serviceName);
    PrintEntries("reloaded", Keytab.Decode(keytab.Encode()).Entries, extraName, username, serviceName);

    Select(username);
    Select(serviceName);
    var verifier = new KerberosService(keytab);
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
    using (var client = await LoginAsync())
    {
        KerberosAcceptance accepted = verifier.Verify(await CreateRequestAsync(client));
        CryptographicOperations.ZeroMemory(accepted.SessionKey);
        if (accepted.Username != username || accepted.Realm != realm ||
            accepted.Credentials?.Authenticated != true || accepted.Ticket?.Service.ToString() != serviceName ||
            accepted.Ticket.Realm != realm)
            throw new InvalidOperationException("Unexpected identity in the accepted service ticket.");
        Console.WriteLine($"accepted\t{accepted.Username}@{accepted.Realm}\t{accepted.Ticket.Service}@{accepted.Ticket.Realm}");
    }

    edits.RemoveAt(2);
    PrintEntries("service-removed", view, extraName, username);
    Throws<KerberosException>(() => keytab.GetEncryptionKey(Name(serviceName), realm, 1, type),
        error => error.Code == KerberosErrorCode.NoKey);
    using (var client = await LoginAsync())
    {
        ApplicationRequest request = await CreateRequestAsync(client);
        Throws<KerberosException>(() => verifier.Verify(request), error => error.Code == KerberosErrorCode.NoKey);
    }
    Console.WriteLine("service-removed\tlookup=no-match\tverify=no-match");

    void PrintEntries(string phase, IReadOnlyList<KeytabEntry> entries, params string[] names)
    {
        if (entries.Count != names.Length)
            throw new InvalidOperationException($"Unexpected entry count in {phase}.");
        for (int i = 0; i < names.Length; i++)
        {
            KeytabEntry entry = entries[i];
            if (entry.QualifiedPrincipalName != $"{names[i]}@{realm}" ||
                entry.PrincipalComponentCount != Name(names[i]).Components.Count ||
                entry.ShortKeyVersion != 1 || entry.KeyVersion != 1 || entry.Key.Type != type)
                throw new InvalidOperationException($"Unexpected entry metadata in {phase}.");
            Console.WriteLine(FormattableString.Invariant(
                $"{phase}\t{entry.QualifiedPrincipalName}\t{entry.PrincipalComponentCount}\t{(int)entry.Principal.Type}\t{entry.ShortKeyVersion}\t{entry.KeyVersion}\t{(int)entry.Key.Type}\t{entry.Timestamp.ToUnixTimeSeconds()}"));
        }
    }

    void Select(string name)
    {
        (EncryptionKey selected, uint version) = keytab.GetEncryptionKey(Name(name), realm, 1, type);
        CryptographicOperations.ZeroMemory(selected.Value);
        if (selected.Type != type || version != 1)
            throw new InvalidOperationException("Unexpected selected key metadata.");
        Console.WriteLine(FormattableString.Invariant($"selected\t{name}@{realm}\t{version}\t{(int)selected.Type}"));
    }

    async Task<KerberosClient> LoginAsync()
    {
        var client = KerberosClient.WithKeytab(username, realm, keytab, configuration, new() { AutoRenewTickets = false });
        try
        {
            await client.LoginAsync(deadline.Token);
        }
        catch
        {
            client.Dispose();
            throw;
        }
        Console.WriteLine($"login\t{client.Principal}@{client.Realm}");
        return client;
    }

    async Task<ApplicationRequest> CreateRequestAsync(KerberosClient client)
    {
        KerberosClientContext context = await client.CreateSpnegoTokenAsync(serviceName, wrapSpnego: false,
            cancellationToken: deadline.Token);
        CryptographicOperations.ZeroMemory(context.SessionKey.Value);
        ApplicationRequest request = Spnego.DecodeKerberosRequest(context.Token);
        Ticket ticket = request.Ticket;
        if (ticket.Service.ToString() != serviceName || ticket.Realm != realm ||
            ticket.EncryptedPart.Type != type || ticket.EncryptedPart.KeyVersion != 1)
            throw new InvalidOperationException("Unexpected metadata in the issued service ticket.");
        Console.WriteLine(FormattableString.Invariant(
            $"ticket\t{ticket.Service}@{ticket.Realm}\t{ticket.EncryptedPart.KeyVersion}\t{(int)ticket.EncryptedPart.Type}"));
        return request;
    }

    static PrincipalName Name(string name) => new(PrincipalNameType.Principal, name);
}

static async Task CheckConfigurationListsAsync(string fixtures)
{
    string[] expected = File.ReadAllLines(Path.Combine(fixtures, "configuration-empty-lists.txt"));
    if (expected.Length != 32)
        throw new InvalidOperationException("Expected 32 combinations from the Go list oracle.");

    var config = new KerberosConfiguration { Realms = [new("X")] };
    for (int mask = 0; mask < expected.Length; mask++)
    {
        var defaults = new KerberosLibraryDefaults();
        var realm = new KerberosRealmConfiguration("X");
        if ((mask & 1) != 0)
            defaults = defaults with { ExtraAddresses = [] };
        if ((mask & 2) != 0)
            realm = realm with { AdminServers = [] };
        if ((mask & 4) != 0)
            realm = realm with { Kdcs = [] };
        if ((mask & 8) != 0)
            realm = realm with { PasswordServers = [] };
        if ((mask & 16) != 0)
            realm = realm with { MasterKdcs = [] };

        config.SetDefaults(defaults with { });
        config.ReplaceRealm(0, realm with { });
        var copy = config with { };
        if (copy.Defaults.ExtraAddresses is not { Count: 0 } || copy.Realms[0] is not
            { AdminServers.Count: 0, Kdcs.Count: 0, PasswordServers.Count: 0, MasterKdcs.Count: 0 })
            throw new InvalidOperationException($"Expected non-null empty configuration lists for combination {mask}.");

        using var json = JsonDocument.Parse(copy.ToJson());
        JsonElement entry = json.RootElement.GetProperty("Realms")[0];
        string actual = string.Join(' ', mask.ToString(CultureInfo.InvariantCulture),
            json.RootElement.GetProperty("LibDefaults").GetProperty("ExtraAddresses").GetRawText(),
            entry.GetProperty("AdminServer").GetRawText(), entry.GetProperty("KDC").GetRawText(),
            entry.GetProperty("KPasswdServer").GetRawText(), entry.GetProperty("MasterKDC").GetRawText());
        if (actual != expected[mask])
            throw new InvalidOperationException($"Expected <{expected[mask]}>, received <{actual}>.");
    }

    config.ReplaceRealm(0, config.Realms[0] with { AdminServers = ["admin.test:749"] });
    string before = config.ToJson();
    if ((await config.GetPasswordEndpointsAsync("X", tcp: true)).Single() != new KerberosEndpoint("admin.test", 464) ||
        config.ToJson() != before)
        throw new InvalidOperationException("The programmatic admin fallback changed the configured password list.");
    config.ReplaceRealm(0, config.Realms[0] with { PasswordServers = null });
    using var resetJson = JsonDocument.Parse(config.ToJson());
    if (config.Realms[0].PasswordServers.Count != 0 ||
        resetJson.RootElement.GetProperty("Realms")[0].GetProperty("KPasswdServer").ValueKind != JsonValueKind.Null)
        throw new InvalidOperationException("Resetting the password list lost its empty lookup view or null JSON value.");
}

static async Task CheckClientConfigAsync(string fixtures)
{
    const string realm = "TEST.GOKRB5";
    const string referral = "REFERRAL.TEST";
    const string host = "host.port.test";
    const string service = "HTTP/" + host;
    using var originalKdc = new TcpListener(IPAddress.Loopback, 0);
    using var replacementKdc = new TcpListener(IPAddress.Loopback, 0);
    originalKdc.Start();
    replacementKdc.Start();
    string originalEndpoint = originalKdc.LocalEndpoint.ToString()!;
    string replacementEndpoint = replacementKdc.LocalEndpoint.ToString()!;

    var original = new KerberosConfiguration
    {
        Defaults = new() { UdpPreferenceLimit = 1, Forwardable = true },
        Realms = [new(realm), new(referral) { Kdcs = [originalEndpoint] }]
    };
    using var client = KerberosClient.WithPassword("user", realm, "fixture", original, new() { AutoRenewTickets = false });
    if (!ReferenceEquals(client.Config, original) || client.TryValidateConfiguration(out _))
        throw new InvalidOperationException("The client did not expose its original configuration or detect the empty realm.");

    var copy = original with { };
    client.Config.SetDefaultRealm("EDITED.TEST");
    client.Config.ReplaceRealm(0, original.Realms[0] with { Kdcs = [originalEndpoint] });
    original.SetDomainRealm(host, referral);
    if (!client.TryValidateConfiguration(out _) || original.Defaults.DefaultRealm != "EDITED.TEST" ||
        client.Config.ResolveRealm(host) != referral || copy.Realms[0].Kdcs.Count != 0)
        throw new InvalidOperationException("Live configuration edits were lost or affected a record copy.");

    var replacement = original with { };
    replacement.SetDefaults(new() { DefaultRealm = "REPLACEMENT.TEST", UdpPreferenceLimit = 1 });
    replacement.SetRealms([new(realm) { Kdcs = [replacementEndpoint] }]);
    replacement.SetDomainRealms([]);
    if (replacement.DomainRealms.Count != 0 || original.ResolveRealm(host) != referral)
        throw new InvalidOperationException("Clearing the replacement's domain mappings affected the original configuration.");
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    CancellationToken token = deadline.Token;
    Task firstLogin = client.LoginAsync(token);
    await ReplyToRequestAsync(originalKdc, KdcRequestType.Authentication, $"krbtgt/{realm}", forwardable: true,
        redirect: referral, onRequest: () => client.Config = replacement);
    await ReplyToRequestAsync(originalKdc, KdcRequestType.Authentication, $"krbtgt/{realm}", forwardable: true);
    await ExpectKdcRejectionAsync(firstLogin);

    if (!ReferenceEquals(client.Config, replacement) || client.Realm != realm)
        throw new InvalidOperationException("Configuration replacement lost reference identity or changed the client realm.");
    Throws<ArgumentNullException>(() => client.Config = null!);
    Task secondLogin = client.LoginAsync(token);
    await ReplyToRequestAsync(replacementKdc, KdcRequestType.Authentication, $"krbtgt/{realm}", forwardable: false);
    await ExpectKdcRejectionAsync(secondLogin);

    byte[] cacheBytes = Convert.FromHexString(File.ReadAllText(Path.Combine(fixtures, "ccache.hex")).Trim());
    var cache = Smb.Kerberos.CredentialCache.Decode(cacheBytes);
    var tgt = cache.GetEntry(new(PrincipalNameType.ServiceInstance, $"krbtgt/{realm}"))!;
    using var cachedClient = KerberosClient.FromCredentialCache(cache, original,
        new() { AutoRenewTickets = false, TimeProvider = new FixedClock(tgt.StartTime.AddMinutes(1)) });
    Task firstServiceRequest = cachedClient.GetServiceTicketAsync(service, token);
    await ReplyToRequestAsync(originalKdc, KdcRequestType.TicketGranting, $"krbtgt/{referral}", forwardable: true);
    await ExpectKdcRejectionAsync(firstServiceRequest);
    cachedClient.Config = replacement;
    Task secondServiceRequest = cachedClient.GetServiceTicketAsync(service, token);
    await ReplyToRequestAsync(replacementKdc, KdcRequestType.TicketGranting, service, forwardable: false);
    await ExpectKdcRejectionAsync(secondServiceRequest);

    client.Config = original;
    using var originalReport = new ConfigSwitchingWriter(() => client.Config = replacement);
    await client.DiagnosticsAsync(originalReport, token);
    using var replacementReport = new StringWriter();
    await client.DiagnosticsAsync(replacementReport, token);
    CheckReport(originalReport.ToString(), original, originalEndpoint);
    CheckReport(replacementReport.ToString(), replacement, replacementEndpoint);

    string populated = File.ReadLines(Path.Combine(fixtures, "kdc-preauthentication.txt"))
        .Single(line => line.StartsWith("encrypted-reply-part populated ", StringComparison.Ordinal));
    KdcReplyPart fixture = KdcReplyPart.Decode(Convert.FromHexString(populated.Split(' ', 3)[2]));
    var clock = new FixedClock(fixture.AuthTime);
    using var exchangeClient = KerberosClient.WithPassword("user", realm, "fixture", replacement,
        new() { AutoRenewTickets = false, DisablePaFxFast = true, TimeProvider = clock });
    EncryptionKey passwordKey = KerberosCryptography.StringToKey(fixture.Key.Type, "fixture", exchangeClient.Principal.GetSalt(realm));
    Task<KdcExchangeResult> asExchange = exchangeClient.AsExchangeAsync(exchangeClient.CreateAsRequest(), cancellationToken: token);
    await ReplyToRequestAsync(replacementKdc, KdcRequestType.Authentication, $"krbtgt/{realm}", forwardable: false,
        encodeReply: request => EncodeReply(request, passwordKey, AS_REP_ENCPART, 25));
    KdcExchangeResult authentication = await asExchange;
    CheckPreauthentication(authentication);
    using (var offline = KerberosClient.WithPassword("user", realm, "fixture", replacement,
        new() { AutoRenewTickets = false, TimeProvider = clock }))
    {
        KdcReplyPart part = offline.DecryptAsReply(authentication.Request, authentication.Reply);
        try
        {
            if (part.Nonce != authentication.Request.Body.Nonce || !part.HasPreauthentication ||
                part.Key.Type != fixture.Key.Type || !CryptographicOperations.FixedTimeEquals(part.Key.Value, fixture.Key.Value) ||
                offline.GetSessionTimes(realm) is not null || offline.GetServiceCacheMetadata().ToJson() != "null")
                throw new InvalidOperationException("The packaged client did not return the offline AS reply part.");
            Bytes(PreauthenticationData.EncodeSequence(fixture.Preauthentication),
                PreauthenticationData.EncodeSequence(part.Preauthentication));
            part.Preauthentication[0].Value[0] ^= 1;
            CheckPreauthentication(authentication);
        }
        finally { CryptographicOperations.ZeroMemory(part.Key.Value); }
    }

    Task<KdcExchangeResult> tgsExchange = exchangeClient.GenerateAndExchangeTgsAsync(
        new(PrincipalNameType.Principal, service), realm, cancellationToken: token);
    await ReplyToRequestAsync(replacementKdc, KdcRequestType.TicketGranting, service, forwardable: false,
        encodeReply: request => EncodeReply(request, fixture.Key, TGS_REP_ENCPART_SESSION_KEY, 26));
    KdcExchangeResult grant = await tgsExchange;
    CheckPreauthentication(grant);
    authentication.ReplyMetadata!.Preauthentication[0].Value[0] ^= 1;
    CheckPreauthentication(grant);
    KdcReplyPart decrypted = grant.Reply.DecryptTgsReplyPart(fixture.Key);
    grant.Reply.VerifyTgsReply(grant.Request, decrypted, replacement, exchangeClient.Principal, clock);
    Bytes(fixture.Key.Value, decrypted.Key.Value);
    decrypted.Key.Value[0] ^= 1;
    decrypted.Preauthentication[0].Value[0] ^= 1;
    KdcReplyPart repeated = grant.Reply.DecryptTgsReplyPart(fixture.Key);
    Bytes(fixture.Key.Value, repeated.Key.Value);
    Bytes(PreauthenticationData.EncodeSequence(fixture.Preauthentication),
        PreauthenticationData.EncodeSequence(repeated.Preauthentication));
    CheckPreauthentication(grant);

    byte[] EncodeReply(KdcRequest request, EncryptionKey key, uint usage, int tag)
    {
        PrincipalName requestedService = request.Body.Service!;
        var part = fixture with { Nonce = request.Body.Nonce, ServiceRealm = realm, Service = requestedService, ApplicationTag = tag };
        var ticket = new Ticket(5, realm, requestedService, new(key.Type, 1, [1, 2, 3]));
        return new KdcReply(request.Type, realm, exchangeClient.Principal, ticket, KerberosCryptography.Encrypt(part.Encode(), key, usage))
        {
            Preauthentication = [new(16502, [0x11])]
        }.Encode();
    }

    void CheckPreauthentication(KdcExchangeResult exchange)
    {
        if (exchange.ReplyMetadata is not { HasPreauthentication: true } metadata ||
            exchange.Reply.Preauthentication is not [{ Type: 16502, Value: [0x11] }])
            throw new InvalidOperationException("The packaged client did not expose the expected reply PA-DATA fields.");
        Bytes(PreauthenticationData.EncodeSequence(fixture.Preauthentication),
            PreauthenticationData.EncodeSequence(metadata.Preauthentication));
    }

    async Task ReplyToRequestAsync(TcpListener listener, KdcRequestType requestType, string requestedService, bool forwardable,
        string? redirect = null, Action? onRequest = null, Func<KdcRequest, byte[]>? encodeReply = null)
    {
        using var connection = await listener.AcceptTcpClientAsync(token);
        using NetworkStream stream = connection.GetStream();
        byte[] header = new byte[4];
        await stream.ReadExactlyAsync(header, token);
        byte[] body = new byte[BinaryPrimitives.ReadInt32BigEndian(header)];
        await stream.ReadExactlyAsync(body, token);
        KdcRequest request = KdcRequest.Decode(body);
        if (request.Type != requestType || request.Body.Realm != realm || request.Body.Service?.ToString() != requestedService ||
            request.Body.Options.IsSet(KerberosIana.FlagIndex.Forwardable) != forwardable)
            throw new InvalidOperationException("The request did not use the expected configuration defaults and realm mapping.");

        onRequest?.Invoke();
        var code = redirect is null ? KerberosErrorCode.ClientPrincipalUnknown : KerberosErrorCode.WrongRealm;
        var error = KerberosErrorMessage.Create(request.Body.Service!, realm, code) with { ClientRealm = redirect };
        byte[] reply = encodeReply?.Invoke(request) ?? error.Encode();
        BinaryPrimitives.WriteInt32BigEndian(header, reply.Length);
        await stream.WriteAsync(header, token);
        await stream.WriteAsync(reply, token);
    }

    static async Task ExpectKdcRejectionAsync(Task exchange)
    {
        try { await exchange; }
        catch (KerberosException error) when (error.Code == KerberosErrorCode.ClientPrincipalUnknown) { return; }
        throw new InvalidOperationException("The client did not receive the expected response from the loopback KDC.");
    }

    static void CheckReport(string report, KerberosConfiguration config, string endpoint)
    {
        string hosts = $"{{\n  \"1\": \"{endpoint}\"\n}}";
        if (!report.Contains($"Krb5 config:\n{config.ToJson()}\n", StringComparison.Ordinal) ||
            !report.EndsWith($"UDP KDCs: {hosts}\nTCP KDCs: {hosts}\n", StringComparison.Ordinal))
            throw new InvalidOperationException("The report did not use one configuration for its settings and endpoints.");
    }
}

static void CheckPasswordKeys(string fixtures)
{
    const string realm = "PA.TËST";
    var principal = new PrincipalName(PrincipalNameType.Principal, "alice/service");
    foreach (string line in File.ReadLines(Path.Combine(fixtures, "password-keys.txt")))
    {
        string[] fields = line.Split('\t');
        string password = Encoding.UTF8.GetString(Convert.FromHexString(fields[1]));
        var initialType = (EncryptionType)int.Parse(fields[2], CultureInfo.InvariantCulture);
        var data = PreauthenticationData.DecodeSequence(Convert.FromHexString(fields[3]));
        int profileId = int.Parse(fields[4], CultureInfo.InvariantCulture);
        (EncryptionKey? key, EncryptionProfile? profile, Exception? error) =
            KerberosCryptography.GetKeyFromPassword(password, principal, realm, initialType, data);

        if ((int?)profile?.Type != (profileId == 0 ? (int?)null : profileId))
            throw new InvalidOperationException($"Unexpected derivation profile for {fields[0]}.");

        string referenceError = fields[7];
        if (referenceError == "-")
        {
            int keyType = int.Parse(fields[5], CultureInfo.InvariantCulture);
            if (error is not null || key is null || (int)key.Type != keyType)
                throw new InvalidOperationException($"Unexpected key result for {fields[0]}.", error);
            Bytes(Convert.FromHexString(fields[6]), key.Value);
            continue;
        }

        bool matches = referenceError switch
        {
            _ when referenceError.StartsWith("error getting encryption type", StringComparison.Ordinal)
                => error is KerberosException { Code: KerberosErrorCode.EncryptionTypeUnsupported },
            _ when referenceError.StartsWith("error unmashal", StringComparison.Ordinal)
                => error is AsnContentException,
            _ when referenceError.EndsWith("s2kparams length", StringComparison.Ordinal)
                => error is FormatException,
            _ when referenceError.EndsWith("s2kparams must be an empty string", StringComparison.Ordinal)
                => error is ArgumentException { ParamName: "iterations" },
            _ when referenceError.EndsWith("character could not be encoded", StringComparison.Ordinal)
                => error is ArgumentException { ParamName: "password" },
            _ => false
        };
        if (key is not null || !matches)
            throw new InvalidOperationException($"Unexpected failure for {fields[0]}.", error);
    }

    const EncryptionType aes = EncryptionType.Aes128CtsHmacSha1;
    foreach (int kind in new[] { PA_ETYPE_INFO, PA_ETYPE_INFO2 })
    {
        var (key, profile, error) = KerberosCryptography.GetKeyFromPassword("fixture", principal, realm, aes,
            [new(kind, [0x30, 0])]);
        if (key is not null || profile?.Type != aes || error is not AsnContentException)
            throw new InvalidOperationException($"Unexpected result for an empty enctype-info list of PA type {kind}.", error);
    }

    byte[] excessiveCount = EncryptionTypeInfo2Entry.EncodeSequence([new(aes, null, [0x80, 0, 0, 0])]);
    var (largeKey, largeProfile, countError) = KerberosCryptography.GetKeyFromPassword("fixture", principal, realm, aes,
        [new(PA_ETYPE_INFO2, excessiveCount)]);
    if (largeKey is not null || largeProfile?.Type != aes || countError is not OverflowException)
        throw new InvalidOperationException("Unexpected result for a PBKDF2 count outside Int32.", countError);
}

static void CheckRfc3961Derivation()
{
    IEncryptionType des = KerberosCryptography.GetProfile(EncryptionType.Des3CbcSha1);
    byte[] desKey = Convert.FromHexString("dce06b1f64c857a11c3db57c51899b2cc1791008ce973b92");
    byte[] usage = [0, 0, 0, 1, 0x55];
    Bytes(Convert.FromHexString("935079d14490a75c3093c4a6e8c3b049c71e6ee705"),
        KerberosCryptography.DeriveRfc3961Random(des, desKey, usage));
    Bytes(Convert.FromHexString("925179d04591a79b5d3192c4a7e9c289b049c71f6ee604cd"),
        KerberosCryptography.DeriveRfc3961Key(des, desKey, usage));

    byte[] key = [0xff, 9, 0x80, 0, 0xff];
    byte[] label = [1, 0, 0xff, 0x80, 2];
    byte[] Random(IEncryptionType profile) => KerberosCryptography.DeriveRfc3961Random(profile, key.AsSpan(1, 3), label.AsSpan(1, 3));
    byte[] Key(IEncryptionType profile) => KerberosCryptography.DeriveRfc3961Key(profile, key.AsSpan(1, 3), label.AsSpan(1, 3));

    var profile = new ExternalRfc3961Profile();
    byte[] seed = Random(profile);
    Bytes(Convert.FromHexString("a10181a20282a3"), seed);
    CheckCalls(profile, "block", "seed", "encrypt:098000:4AB5", "encrypt:098000:A10181", "encrypt:098000:A20282");
    seed[^1] = 0;
    Bytes(Convert.FromHexString("a30383"), profile.Ciphertext);

    var zeroSeed = new ExternalRfc3961Profile(seedBits: 7, emptyCiphertext: true);
    Bytes([], Random(zeroSeed));
    CheckCalls(zeroSeed, "block", "seed", "encrypt:098000:4AB5");

    foreach (int round in new[] { 1, 2 })
    {
        var failing = new ExternalRfc3961Profile(failRound: round);
        Throws<CryptographicException>(() => Random(failing), error => ReferenceEquals(error, failing.CallbackFailure));
        CheckCalls(failing, round == 1
            ? ["block", "seed", "encrypt:098000:4AB5"]
            : ["block", "seed", "encrypt:098000:4AB5", "encrypt:098000:A10181"]);
    }

    var stalled = new ExternalRfc3961Profile(emptyCiphertext: true);
    Throws<CryptographicException>(() => Random(stalled));
    CheckCalls(stalled, "block", "seed", "encrypt:098000:4AB5");

    var derivation = new ExternalRfc3961Profile();
    byte[] derived = Key(derivation);
    Bytes([0x11, 0x22, 0x33, 0x44], derived);
    if (!ReferenceEquals(derived, derivation.KeyOutput))
        throw new InvalidOperationException("The RFC 3961 helper did not return the profile's key buffer.");
    CheckCalls(derivation, "derive:098000:00FF80", "random-to-key:A600FF");

    var failedDerivation = new ExternalRfc3961Profile { FailDeriveRandom = true };
    Throws<CryptographicException>(() => Key(failedDerivation), error => ReferenceEquals(error, failedDerivation.CallbackFailure));
    CheckCalls(failedDerivation, "derive:098000:00FF80");

    static void CheckCalls(ExternalRfc3961Profile profile, params string[] expected)
    {
        if (!profile.Calls.SequenceEqual(expected))
            throw new InvalidOperationException($"Unexpected RFC 3961 callback sequence: {string.Join(", ", profile.Calls)}.");
    }
}

static void CheckCryptoPrimitives()
{
    Bytes(Convert.FromHexString("be072631276b1955"), KerberosCryptography.NFold("012345"u8, 8));
    Bytes(Convert.FromHexString("be072631276b1955"), KerberosCryptography.NFoldBits("012345"u8, 64));
    Bytes(Convert.FromHexString("60e7e8a1c2b5f3c0"), KerberosCryptography.NFoldBits("012345"u8, 65));
    Bytes([], KerberosCryptography.NFoldBits("012345"u8, 7));
    Throws<ArgumentException>(() => KerberosCryptography.NFoldBits([], 8), error => error.ParamName == "input");
    Throws<ArgumentOutOfRangeException>(() => KerberosCryptography.NFoldBits("012345"u8, 0),
        error => error.ParamName == "outputBits");
    Throws<ArgumentOutOfRangeException>(() => KerberosCryptography.NFoldBits("012345"u8, -1),
        error => error.ParamName == "outputBits");
    Throws<ArgumentOutOfRangeException>(() => KerberosCryptography.NFold("012345"u8, 0),
        error => error.ParamName == "outputLength");

    IEncryptionType aes = KerberosCryptography.GetProfile(EncryptionType.Aes128CtsHmacSha256);
    byte[] aesKey = Convert.FromHexString("3705d96080c17728a0e800eab6e0d23c");
    Bytes(Convert.FromHexString("9d188616f63852fe86915bb840b4a886ff3e6bb0f819b49b893393d393854295"),
        KerberosCryptography.Sha2KdfBits(aes, aesKey, "prf"u8, "test"u8, 256));
    Bytes(Convert.FromHexString("f6ec194eaf8e9725"),
        KerberosCryptography.Sha2KdfBits(aes, aesKey, "prf"u8, "test"u8, 65));

    byte[] body = Convert.FromHexString("ef85fb890bb8472f4dab20394dca781d");
    byte[] tag = Convert.FromHexString("ad877eda39d50c870c0d5a0a8e48c718");
    Bytes(tag, KerberosCryptography.GetIntegrityHash(aes, aesKey, new byte[16], body, 2));
    if (!KerberosCryptography.VerifyRfc8009Integrity(aes, aesKey, [.. body, .. tag], 2) ||
        KerberosCryptography.VerifyRfc8009Integrity(aes, aesKey, [.. body, .. tag], 3))
        throw new InvalidOperationException("Unexpected RFC 8009 verification result.");

    IEncryptionType des = KerberosCryptography.GetProfile(EncryptionType.Des3CbcSha1);
    byte[] desKey = Convert.FromHexString("dce06b1f64c857a11c3db57c51899b2cc1791008ce973b92");
    byte[] desTag = Convert.FromHexString("71a68cbe1b0b41fe14ce4e855e890b56095e0789");
    if (!KerberosCryptography.VerifyRfc3961Integrity(des, desKey, [0xff, .. desTag], "test"u8, 1) ||
        KerberosCryptography.VerifyRfc3961Integrity(des, desKey, desTag, "TEST"u8, 1))
        throw new InvalidOperationException("Unexpected RFC 3961 verification result.");

    if (!KerberosCryptography.TryParseSha2IterationParameters("00000002", out uint iterations) || iterations != 2 ||
        KerberosCryptography.TryParseSha2IterationParameters("invalid!", out iterations) || iterations != 32768)
        throw new InvalidOperationException("Unexpected RFC 8009 string-to-key parameters.");
}

static void CheckRfc8009StringToKey(string referenceDirectory)
{
    foreach (string line in File.ReadLines(Path.Combine(referenceDirectory, "rfc8009-string-to-key.txt")))
    {
        string[] fields = line.Split(' ');
        if (fields[0] == "salt")
        {
            byte[] name = Decode(fields[1]);
            byte[] salt = Decode(fields[2]);
            byte[] expected = Decode(fields[3]);
            Bytes(expected, KerberosCryptography.Sha2Salt(name, salt));
            string textName = Encoding.UTF8.GetString(name);
            if (name.AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(textName)))
                Bytes(expected, KerberosCryptography.Sha2Salt(textName, salt));
            continue;
        }

        var id = (EncryptionType)int.Parse(fields[1], CultureInfo.InvariantCulture);
        long iterations = long.Parse(fields[2], CultureInfo.InvariantCulture);
        string password = Encoding.UTF8.GetString(Decode(fields[3]));
        byte[] saltBuffer = [0x7f, .. Decode(fields[4]), 0x7f];
        ReadOnlySpan<byte> rawSalt = saltBuffer.AsSpan(1, saltBuffer.Length - 2);
        var custom = fields[0] == "custom" ? new ExternalRfc8009Profile(id) : null;
        IEncryptionType profile = custom is null ? KerberosCryptography.GetProfile(id) : custom;
        byte[] key = Decode(fields[6]);
        Bytes(Decode(fields[5]), KerberosCryptography.Sha2StringToPbkdf2(profile, password, rawSalt, iterations));
        if (custom is not null)
        {
            if (!custom.Calls.SequenceEqual(["hash"]))
                throw new InvalidOperationException("Unexpected RFC 8009 PBKDF2 callbacks.");
            custom.Calls.Clear();
        }
        Bytes(key, KerberosCryptography.Sha2StringToKeyIter(profile, password, rawSalt, iterations));
        CheckCallbacks(custom);
        if (iterations >= 0)
        {
            string parameters = iterations.ToString("X8", CultureInfo.InvariantCulture);
            Bytes(key, KerberosCryptography.Sha2StringToKey(profile, password, rawSalt, parameters));
            CheckCallbacks(custom);
        }
    }

    var invalid = new ExternalRfc8009Profile((EncryptionType)(-8009));
    foreach (string parameters in new[] { "", "1234", "0000000G" })
        Throws<FormatException>(() => KerberosCryptography.Sha2StringToKey(invalid, "password", "salt"u8, parameters));
    Throws<OverflowException>(() => KerberosCryptography.Sha2StringToKey(invalid, "password", "salt"u8, "80000000"));
    Throws<OverflowException>(() => KerberosCryptography.Sha2StringToKeyIter(invalid, "password", "salt"u8, (long)int.MaxValue + 1));
    if (invalid.Calls.Count != 0)
        throw new InvalidOperationException("Invalid RFC 8009 parameters reached the profile.");

    var failure = new CryptographicException("Synthetic derivation error.");
    invalid.DerivationError = failure;
    Throws<CryptographicException>(() => KerberosCryptography.Sha2StringToKeyIter(invalid, "password", "salt"u8, 1),
        error => ReferenceEquals(error, failure));
    CheckCallbacks(invalid);

    static byte[] Decode(string field) => field == "-" ? [] : Convert.FromHexString(field);

    static void CheckCallbacks(ExternalRfc8009Profile? profile)
    {
        if (profile is null)
            return;
        if (!profile.Calls.SequenceEqual(["hash", "random-to-key", "derive-key"]))
            throw new InvalidOperationException("Unexpected RFC 8009 string-to-key callback order.");
        profile.Calls.Clear();
    }
}

static void CheckCommonChecksum()
{
    IEncryptionType aes = KerberosCryptography.GetProfile(EncryptionType.Aes128CtsHmacSha256);
    byte[] aesKey = Convert.FromHexString("3705d96080c17728a0e800eab6e0d23c");
    byte[] aesData = Convert.FromHexString("000102030405060708090a0b0c0d0e0f1011121314");
    byte[] aesTag = Convert.FromHexString("d78367186643d67b411cba9139fc1dee");
    if (!KerberosCryptography.VerifyChecksum(aes, aesKey, aesData, aesTag, 2) ||
        KerberosCryptography.VerifyChecksum(aes, aesKey, aesData, aesTag, 3))
        throw new InvalidOperationException("Unexpected RFC 8009 common checksum verification result.");

    IEncryptionType profile = new ExternalChecksumProfile();
    byte[] key = Enumerable.Repeat((byte)0x5a, 140).ToArray();
    byte[] common = Convert.FromHexString("1304ff38c20b13c1aa86dfde33fb50e9af");
    byte[] specific = Convert.FromHexString("8cea77111fc7418b05c26682871f916bae");
    var typedKey = new EncryptionKey(profile.Type, key);
    var typedChecksum = new KerberosChecksum(profile.ChecksumType, specific);
    Bytes(common, KerberosCryptography.GetChecksumHash(profile, key, [], 0));
    if (!KerberosCryptography.VerifyChecksum(profile, key, [], common, 0) ||
        KerberosCryptography.VerifyChecksum(profile, key, [], specific, 0) ||
        KerberosCryptography.VerifyChecksum(profile, key, [], common.AsSpan(1), 0) ||
        KerberosCryptography.VerifyChecksum(profile, [], [], [], 0) ||
        !KerberosCryptography.VerifyChecksum(profile, [], typedKey, 0, typedChecksum) ||
        KerberosCryptography.VerifyChecksum(profile, [], typedKey, 0, typedChecksum with { Value = common }))
        throw new InvalidOperationException("Unexpected external profile checksum verification result.");
    Throws<KerberosException>(() => KerberosCryptography.GetProfile(profile.Type),
        error => error.Code == KerberosErrorCode.EncryptionTypeUnsupported);
}

static void CheckFlagBatches(string fixtures)
{
    foreach (string line in File.ReadLines(Path.Combine(fixtures, "kerberos-flag-batches.txt")))
    {
        string[] fields = line.Split(' ');
        int bitLength = int.Parse(fields[1], CultureInfo.InvariantCulture);
        byte[] initial = fields[2] == "-" ? new byte[4] : Convert.FromHexString(fields[2]);
        KerberosFlags flags = fields[2] == "-" ? default : new(initial, bitLength);
        KerberosFlags copy = flags;
        KerberosFlags set = flags.SetFlags(ParseIndices(fields[3]));
        KerberosFlags unset = set.UnsetFlags(ParseIndices(fields[4]));

        Bytes(initial, flags.ToByteArray());
        Bytes(initial, copy.ToByteArray());
        Bytes(Convert.FromHexString(fields[5]), set.ToByteArray());
        Bytes(Convert.FromHexString(fields[6]), unset.ToByteArray());
        if (set.BitLength != bitLength || unset.BitLength != bitLength ||
            set.SetFlags() != set || unset.UnsetFlags() != unset)
            throw new InvalidOperationException($"Batch edits changed the bit length or an empty edit changed {fields[0]}.");
    }

    var flagsToSet = new KerberosFlags([0x40, 0, 0, 0, 0x08], 37);
    var flagsToUnset = flagsToSet.With(32);
    Throws<ArgumentOutOfRangeException>(() => flagsToSet.SetFlags(32, 37, -1),
        error => error.ParamName == "index" && error.ActualValue is 37);
    Throws<ArgumentOutOfRangeException>(() => flagsToUnset.UnsetFlags(32, -1, 40, 36),
        error => error.ParamName == "index" && error.ActualValue is -1);
    Bytes([0x40, 0, 0, 0, 0x08], flagsToSet.ToByteArray());
    Bytes([0x40, 0, 0, 0, 0x88], flagsToUnset.ToByteArray());

    ReadOnlySpan<int> extension = stackalloc int[] { 32, 36 };
    if (flagsToSet.SetFlags(extension) != flagsToUnset || flagsToUnset.UnsetFlags(extension).IsSet(36))
        throw new InvalidOperationException("Batch edits from a caller-owned span produced incorrect extension flags.");

    static int[] ParseIndices(string field) => field == "-" ? [] :
        Array.ConvertAll(field.Split(','), index => int.Parse(index, CultureInfo.InvariantCulture));
}

static void CheckKeyGeneration(string fixtures)
{
    EncryptionType[] builtIns =
    [
        EncryptionType.Des3CbcSha1, EncryptionType.Aes128CtsHmacSha1, EncryptionType.Aes256CtsHmacSha1,
        EncryptionType.Aes128CtsHmacSha256, EncryptionType.Aes256CtsHmacSha384, EncryptionType.Rc4Hmac
    ];
    string[] actual = new string[builtIns.Length + 1];
    for (int i = 0; i < builtIns.Length; i++)
    {
        EncryptionType type = builtIns[i];
        actual[i] = Describe(EncryptionKey.Generate(type));
        if (Describe(EncryptionKey.Generate(KerberosCryptography.GetProfile(type))) != actual[i])
            throw new InvalidOperationException($"Key generation overloads differ for {type}.");
    }

    var external = new ExternalKeyGenerationProfile();
    var externalKey = Describe(EncryptionKey.Generate(external));
    actual[^1] = FormattableString.Invariant($"{externalKey} {external.RandomToKeyCalls}");
    if (!actual.SequenceEqual(File.ReadLines(Path.Combine(fixtures, "encryption-key-generation.txt"))))
        throw new InvalidOperationException("Generated key types, lengths or random-to-key calls differ from pinned Go.");

    string protocolKey = Describe(KerberosCryptography.GenerateKey(external));
    if (protocolKey != FormattableString.Invariant($"{(int)external.Type} {external.KeySize}") ||
        external.RandomToKeyCalls != 1)
        throw new InvalidOperationException("Protocol key generation did not use the external profile's random-to-key operation.");

    static string Describe(EncryptionKey key)
    {
        int length = key.Value.Length;
        CryptographicOperations.ZeroMemory(key.Value);
        return FormattableString.Invariant($"{(int)key.Type} {length}");
    }
}

static void CheckProfileSalts(string fixtures)
{
    const string password = "pássword-value";
    foreach (string line in File.ReadLines(Path.Combine(fixtures, "profile-salts.txt")))
    {
        string[] fields = line.Split(' ');
        EncryptionType type = (EncryptionType)int.Parse(fields[0], CultureInfo.InvariantCulture);
        IEncryptionType profile = KerberosCryptography.GetProfile(type);
        byte[] salt = fields[2] == "-" ? [] : Convert.FromHexString(fields[2]);
        string? parameters = fields[3] == "-" ? null : fields[3];
        EncryptionKey key = KerberosCryptography.StringToKeyWithSaltBytes(profile, password, salt, parameters);
        if (key.Type != type || !key.Value.AsSpan().SequenceEqual(Convert.FromHexString(fields[4])))
            throw new InvalidOperationException($"{type} {fields[1]} salt key differs from pinned Go.");
    }

    IEncryptionType textProfile = new ExternalKeyGenerationProfile();
    Bytes(SHA256.HashData("passwordsaltdefault"u8),
        KerberosCryptography.StringToKey(textProfile, "password", "salt").Value);
    Throws<NotSupportedException>(() => textProfile.StringToKeyWithSaltBytes("password", "salt"u8));
    byte[] saltBuffer = [0x55, 0x00, 0xff, 0x80, 0x55];
    Throws<NotSupportedException>(() => KerberosCryptography.StringToKeyWithSaltBytes(textProfile, "password", saltBuffer));

    IEncryptionType byteProfile = new ExternalByteSaltProfile();
    byte[] saltBytes = [0x00, 0xff, 0x80];
    Bytes(SHA256.HashData([.. "password"u8, .. saltBytes, .. "default"u8]),
        byteProfile.StringToKeyWithSaltBytes("password", saltBuffer.AsSpan(1, 3)));
    var externalKey = KerberosCryptography.StringToKeyWithSaltBytes(byteProfile, "password", saltBuffer.AsSpan(1, 3), "custom");
    if (externalKey.Type != byteProfile.Type)
        throw new InvalidOperationException("Byte-salt derivation did not use the external profile's encryption type.");
    Bytes(SHA256.HashData([.. "password"u8, .. saltBytes, .. "custom"u8]), externalKey.Value);
}

static void CheckProfileHashFactory()
{
    EncryptionProfile builtIn = KerberosCryptography.GetProfile(EncryptionType.Aes256CtsHmacSha384);
    byte[] input = [0xff, 0x00, 0x42, 0x80, 0x0a];
    using HashAlgorithm builtInHash = builtIn.GetHashFunc()();
    Bytes(SHA384.HashData(input), builtInHash.ComputeHash(input));

    IEncryptionType external = new ExternalHashProfile(SHA512.Create);
    Func<HashAlgorithm> factory = external.GetHashFunc();
    using HashAlgorithm first = factory();
    using HashAlgorithm second = factory();
    first.TransformBlock(input, 0, 2, null, 0);
    Bytes(SHA512.HashData([]), second.ComputeHash([]));
    first.TransformFinalBlock(input, 2, input.Length - 2);
    Bytes(SHA512.HashData(input), first.Hash!);
}

static async Task<int> CheckMetadataAndLogging(string fixtures)
{
    const int lmOwf = PacNtlmSupplementalCredentialFlagIndex.LmOwf;
    const int ntOwf = PacNtlmSupplementalCredentialFlagIndex.NtOwf;
    string[] flagIndices =
    [
        FormattableString.Invariant($"NTLMSupCredLMOWF {lmOwf}"),
        FormattableString.Invariant($"NTLMSupCredNTOWF {ntOwf}")
    ];
    if (!flagIndices.SequenceEqual(File.ReadLines(Path.Combine(fixtures, "pac-ntlm-flag-indices.txt")),
            StringComparer.Ordinal))
        throw new InvalidOperationException("PAC NTLM supplemental credential flag indices differ from gokrb5.");

    byte[] payload = [0xA5];
    var credentials = new PacCredentialsInfo(0, uint.MaxValue, payload);
    uint credentialsVersion = credentials.Version;
    uint credentialsEType = credentials.EType;
    ReadOnlyMemory<byte> ciphertext = credentials.PACCredentialDataEncrypted;
    Array.Clear(payload);
    var emptyCredentialsPac = KerberosPac.Decode(Convert.FromHexString(
        "01000000000000000200000008000000180000000000000000000000FFFFFFFF"));
    PacCredentialsInfo emptyCredentials = KerberosPac.DecodeCredentialsInfo(emptyCredentialsPac.Buffers[0].Data.Span);
    if (credentialsVersion != 0 || credentialsEType != uint.MaxValue || !emptyCredentials.PACCredentialDataEncrypted.IsEmpty ||
        emptyCredentialsPac.CredentialsInfo is not { Version: 0, EType: uint.MaxValue, PACCredentialDataEncrypted.IsEmpty: true })
        throw new InvalidOperationException("Unexpected PAC credential information envelope from the Kerberos package.");
    Bytes([0xA5], ciphertext.ToArray());

    var config = KerberosConfiguration.Parse("[libdefaults]\n default_realm = PORT.TEST");
    IKerberosAuthenticator authenticator = new KerberosBasicAuthenticator(
        "Basic invalid!", "HTTP/host.port.test", config, new KerberosService(new Keytab()));
    if (config.Defaults.DefaultRealm != "PORT.TEST" || authenticator.Mechanism != "Kerberos Basic")
        return 1;

    byte[] Fixture(string name) => Convert.FromHexString(File.ReadAllText(Path.Combine(fixtures, name + ".hex")).Trim());
    var keytab = Keytab.Decode(Fixture("pac-keytab"));
    var (serviceKey, _) = keytab.GetEncryptionKey(PrincipalName.Parse("sysHTTP").Name, "TEST.GOKRB5", 2,
        EncryptionType.Aes256CtsHmacSha1);
    byte[] encodedPac = Fixture("pac");
    byte[] input = encodedPac.ToArray();
    var pac = KerberosPac.Decode(input);
    ReadOnlyMemory<byte> pacData = pac.Data;
    Array.Clear(input);
    if (!pacData.Span.SequenceEqual(encodedPac))
        throw new InvalidOperationException("The decoded PAC did not retain the original encoding.");
    PacBuffer clientBuffer = pac.Buffers.Single(buffer => buffer.Type == 10);
    var (type, data) = clientBuffer;
    var standaloneBuffer = new PacBuffer(type, data);
    ulong offset = clientBuffer.Offset;
    if (offset != 640 || data.Length != 28 || standaloneBuffer.Offset != 0 || standaloneBuffer != clientBuffer ||
        standaloneBuffer.GetHashCode() != clientBuffer.GetHashCode())
        return 1;

    var (verified, checksumInput) = pac.VerifyWithChecksumInput(serviceKey);
    if (!checksumInput.Span.SequenceEqual(Fixture("pac-checksum-input")))
        throw new InvalidOperationException("The packaged PAC verifier returned different service checksum input from gokrb5.");
    if (!pacData.Span.SequenceEqual(encodedPac))
        throw new InvalidOperationException("PAC verification changed the original encoding.");
    var (_, clientName) = verified.Client;
    if (clientName != "testuser1" || verified.Client.NameLength != 18 ||
        verified.UpnDns is not { UpnLength: 42, UpnOffset: 16, DnsDomainNameLength: 22, DnsDomainNameOffset: 64 } ||
        !new KerberosFlags(verified.Logon.UserFlags).IsSet(PacUserFlagIndex.ExtraSids))
        return 1;

    byte[] oddClient = [.. data.Span, 0xA5];
    BinaryPrimitives.WriteUInt16LittleEndian(oddClient.AsSpan(8), 19);
    byte[] logon = pac.Buffers.Single(buffer => buffer.Type == 1).Data.ToArray();
    BinaryPrimitives.WriteUInt32LittleEndian(logon.AsSpan(176), 0x89AB_CDEF);
    BinaryPrimitives.WriteUInt32LittleEndian(logon.AsSpan(180), 0x0123_4567);
    BinaryPrimitives.WriteUInt32LittleEndian(logon.AsSpan(212), 0xFEDC_BA97);
    var decoded = KerberosPac.DecodeLogonInfo(logon);
    if (KerberosPac.DecodeClientInfo(oddClient) is not { Name: "testuser1", NameLength: 19 } ||
        decoded.Reserved1 != (0x89AB_CDEFu, 0x0123_4567u) || decoded.Reserved3 != 0xFEDC_BA97u)
        return 1;

    try { await authenticator.AuthenticateAsync(); return 1; }
    catch (System.FormatException) { }
    var culture = (CultureInfo)CultureInfo.InvariantCulture.Clone();
    culture.NumberFormat.NumberDecimalSeparator = ",";
    CultureInfo.CurrentCulture = culture;
    using var clientLog = new StringWriter();
    using var serviceLog = new StringWriter();
    using var client = KerberosClient.WithPassword("fixture", "PORT.TEST", "fixture", config,
        new() { Logger = clientLog.Write });
    client.Log("client {0} {1:F1}", "fixture", 1.5);
    client.Log("line\n");
    new SpnegoMechanism(client, "HTTP/localhost").Log("ignored");
    var service = new KerberosService(new Keytab(), new() { Logger = serviceLog.Write });
    new SpnegoMechanism(service).Log("service {0}", 7);
    return config.Defaults.DefaultRealm == "PORT.TEST"
        && clientLog.ToString() == "client fixture 1.5\nline\n"
        && serviceLog.ToString() == "service 7\n"
        && KerberosHttp.UnauthorizedMessage == "Unauthorised.\n" ? 0 : 1;
}

static void Bytes(byte[] expected, byte[] actual)
{
    if (!expected.AsSpan().SequenceEqual(actual))
        throw new InvalidOperationException($"Expected {Convert.ToHexString(expected)}, got {Convert.ToHexString(actual)}.");
}

static void Throws<T>(Action operation, Func<T, bool>? matches = null) where T : Exception
{
    try { operation(); }
    catch (T error) when (matches is null || matches(error)) { return; }
    throw new InvalidOperationException($"Expected {typeof(T).Name}.");
}

sealed class ConfigSwitchingWriter : StringWriter
{
    private readonly Action _replaceConfig;

    private bool _switched;

    public ConfigSwitchingWriter(Action replaceConfig)
    {
        _replaceConfig = replaceConfig;
    }

    public override Task WriteAsync(ReadOnlyMemory<char> buffer, CancellationToken cancellationToken = default)
    {
        if (!_switched)
        {
            _switched = true;
            _replaceConfig();
        }
        return base.WriteAsync(buffer, cancellationToken);
    }
}

sealed class FixedClock : TimeProvider
{
    private readonly DateTimeOffset _now;

    public FixedClock(DateTimeOffset now)
    {
        _now = now;
    }

    public override DateTimeOffset GetUtcNow() => _now;
}

class ContextOnlyMechanism : IGssMechanism
{
    public string Oid => Spnego.KerberosOid;
    public Task AcquireCredentialsAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task<GssInitiatorContext> InitSecurityContextAsync(CancellationToken cancellationToken)
        => throw new NotSupportedException();
    public GssContextResult AcceptSecurityContext(IGssContextToken token, IPAddress? clientAddress) => token.Verify();
}

sealed class FixtureMechanism : ContextOnlyMechanism, IGssMechanism
{
    private readonly EncryptionKey _key;

    public FixtureMechanism(EncryptionKey key)
    {
        _key = key;
    }

    public GssMicToken GetMic(ReadOnlySpan<byte> message) => GssMicToken.Create(message, _key);
    public bool VerifyMic(ReadOnlySpan<byte> message, GssMicToken token)
        => token.Flags == GssTokenFlags.None && token.Verify(message, _key, GSSAPI_INITIATOR_SIGN);
    public GssWrapToken Wrap(ReadOnlySpan<byte> message) => GssWrapToken.Create(message, _key);

    public byte[] Unwrap(GssWrapToken token)
    {
        if (token.Flags != GssTokenFlags.None || token.RotationCount != 0)
            throw new NotSupportedException();
        if (!token.Verify(_key, GSSAPI_INITIATOR_SEAL))
            throw new KerberosException(KerberosErrorCode.BadIntegrity, "Invalid Wrap checksum.");
        return token.Payload;
    }
}

class ContextOnlyToken : IGssContextToken
{
    public virtual byte[] Encode() => [];
    public GssContextResult Verify(KerberosService? service, IPAddress? clientAddress) => new(GssStatus.ContinueNeeded);
}

sealed class ExternalToken : ContextOnlyToken, IGssContextToken
{
    private readonly byte[] _payload;

    public ExternalToken(byte[] payload)
    {
        _payload = payload;
    }

    public override byte[] Encode() => _payload;
    public IGssContextToken Decode(ReadOnlyMemory<byte> encoding) => new ExternalToken(encoding.ToArray());
}

class ExternalKeyGenerationProfile : IEncryptionType
{
    public EncryptionType Type => (EncryptionType)(-1111);
    public int KeySize => 32;
    public int ReportedKeySize => 11;
    public int KeySeedBits => 128;
    public int RandomToKeyCalls { get; private set; }

    public int ChecksumType => throw new NotSupportedException();
    public string DefaultParameters => "default";
    public int IntegrityBits => throw new NotSupportedException();
    public int MessageBlockSize => throw new NotSupportedException();
    public int CipherBlockBits => throw new NotSupportedException();
    public int ConfounderSize => throw new NotSupportedException();
    public HashAlgorithmName Hash => throw new NotSupportedException();

    public byte[] RandomToKey(ReadOnlySpan<byte> seed)
    {
        RandomToKeyCalls++;
        if (seed.Length != KeySeedBits / 8)
            throw new InvalidOperationException("Unexpected external profile seed length.");
        return SHA256.HashData(seed);
    }
    public byte[] StringToKey(string password, string salt, string? parameters)
        => SHA256.HashData(Encoding.UTF8.GetBytes(password + salt + (parameters ?? DefaultParameters)));
    public byte[] DeriveKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label) => throw new NotSupportedException();
    public byte[] DeriveRandom(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label) => throw new NotSupportedException();
    public (byte[] NextIv, byte[] Ciphertext) EncryptData(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
        => throw new NotSupportedException();
    public (byte[] NextIv, byte[] Ciphertext) EncryptMessage(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, uint usage)
        => throw new NotSupportedException();
    public byte[] DecryptData(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data) => throw new NotSupportedException();
    public byte[] DecryptMessage(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, uint usage)
        => throw new NotSupportedException();
    public bool VerifyIntegrity(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> plaintext, uint usage)
        => throw new NotSupportedException();
    public byte[] GetChecksumHash(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, uint usage) => throw new NotSupportedException();
    public bool VerifyChecksum(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> checksum, uint usage)
        => throw new NotSupportedException();
}

sealed class ExternalByteSaltProfile : ExternalKeyGenerationProfile, IEncryptionType
{
    public byte[] StringToKeyWithSaltBytes(string password, ReadOnlySpan<byte> salt, string? parameters)
        => SHA256.HashData([.. Encoding.UTF8.GetBytes(password), .. salt, .. Encoding.UTF8.GetBytes(parameters ?? DefaultParameters)]);
}

sealed class ExternalHashProfile : ExternalKeyGenerationProfile, IEncryptionType
{
    private readonly Func<HashAlgorithm> _factory;

    public ExternalHashProfile(Func<HashAlgorithm> factory)
    {
        _factory = factory;
    }

    public Func<HashAlgorithm> GetHashFunc() => _factory;
}

sealed class ExternalRfc3961Profile
    : ExternalKeyGenerationProfile, IEncryptionType
{
    private readonly int _seedBits;
    private readonly int _failRound;
    private readonly bool _emptyCiphertext;

    private int _round;
    public List<string> Calls { get; } = [];
    public byte[] Ciphertext { get; } = new byte[3];
    public byte[] KeyOutput { get; } = [0x11, 0x22, 0x33, 0x44];
    public CryptographicException CallbackFailure { get; } = new("Fixture callback failure.");
    public bool FailDeriveRandom { get; init; }

    public new int CipherBlockBits
    {
        get { Calls.Add("block"); return 17; }
    }

    public new int KeySeedBits
    {
        get { Calls.Add("seed"); return _seedBits; }
    }

    public ExternalRfc3961Profile(int seedBits = 57, int failRound = 0, bool emptyCiphertext = false)
    {
        _seedBits = seedBits;
        _failRound = failRound;
        _emptyCiphertext = emptyCiphertext;
    }

    public new (byte[] NextIv, byte[] Ciphertext) EncryptData(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        Calls.Add($"encrypt:{Convert.ToHexString(key)}:{Convert.ToHexString(data)}");
        if (++_round == _failRound)
            throw CallbackFailure;
        Ciphertext[0] = (byte)(0xa0 + _round);
        Ciphertext[1] = (byte)_round;
        Ciphertext[2] = (byte)(0x80 + _round);
        return ([0xfe], _emptyCiphertext ? [] : Ciphertext);
    }

    public new byte[] DeriveRandom(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label)
    {
        Calls.Add($"derive:{Convert.ToHexString(key)}:{Convert.ToHexString(label)}");
        return FailDeriveRandom ? throw CallbackFailure : [0xa6, 0, 0xff];
    }

    public new byte[] RandomToKey(ReadOnlySpan<byte> seed)
    {
        Calls.Add($"random-to-key:{Convert.ToHexString(seed)}");
        return KeyOutput;
    }
}

sealed class ExternalRfc8009Profile : ExternalKeyGenerationProfile, IEncryptionType
{
    private readonly EncryptionType _id;

    public new EncryptionType Type => _id;
    public new int ReportedKeySize => 73;
    public List<string> Calls { get; } = [];
    public CryptographicException? DerivationError { get; set; }

    public ExternalRfc8009Profile(EncryptionType id)
    {
        _id = id;
    }

    public Func<HashAlgorithm> GetHashFunc()
    {
        Calls.Add("hash");
        return SHA512.Create;
    }

    public new byte[] RandomToKey(ReadOnlySpan<byte> seed)
    {
        Calls.Add("random-to-key");
        byte[] key = [.. seed, 0xa5];
        key.AsSpan(0, seed.Length).Reverse();
        return key;
    }

    public new byte[] DeriveKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label)
    {
        Calls.Add("derive-key");
        if (DerivationError is not null)
            throw DerivationError;
        return [.. key, .. label];
    }
}

sealed class ExternalChecksumProfile : ExternalKeyGenerationProfile, IEncryptionType
{
    public new int ChecksumType => -1112;
    public new int IntegrityBits => 136;
    public new HashAlgorithmName Hash => HashAlgorithmName.SHA256;
    public int? HmacBlockSize => 128;
    public Func<HashAlgorithm> GetHashFunc() => SHA512.Create;

    public new byte[] DeriveKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label)
        => key.IsEmpty ? throw new CryptographicException("Empty fixture key.") : [.. key, .. label];

    public new byte[] GetChecksumHash(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, uint usage)
    {
        byte[] input = new byte[5 + data.Length];
        BinaryPrimitives.WriteUInt32BigEndian(input, usage);
        input[4] = 0x99;
        data.CopyTo(input.AsSpan(5));
        return HMACSHA256.HashData(key, input)[..17];
    }

    public new bool VerifyChecksum(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> checksum, uint usage)
        => CryptographicOperations.FixedTimeEquals(checksum, GetChecksumHash(key, data, usage));
}
