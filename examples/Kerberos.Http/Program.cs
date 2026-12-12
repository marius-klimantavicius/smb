using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Smb.Kerberos;

const string usage = """
    server LISTEN_URI SERVICE_KEYTAB [--keytab-principal PRINCIPAL] [--cookie-name NAME]
        [--insecure-cookie] [--show-ad] [--no-sessions]
    client URL KRB5_CONF USER REALM CLIENT_KEYTAB
        [--spn SPN] [--kdc ENDPOINT] [--twice] [--fast] [--preemptive] [--body-only]
    demo LISTEN_URI KRB5_CONF REALM SERVICE_KEYTAB SPN FIRST_USER FIRST_KEYTAB SECOND_USER SECOND_KEYTAB
        [--show-ad] [--keytab-principal PRINCIPAL] [--kdc ENDPOINT] [--no-fast]
    renew KRB5_CONF USER REALM CLIENT_KEYTAB SERVICE_PRINCIPAL
        [--kdc ENDPOINT] [--interval DURATION] [--count COUNT] [--quiet]
    Server keys are supplied as base64 in KERBEROS_HTTP_SIGNING_KEY and KERBEROS_HTTP_ENCRYPTION_KEY.
    If neither is supplied, the server generates new keys on each launch.
    """;

using var stop = new CancellationTokenSource();
Console.CancelKeyPress += (_, signal) =>
{
    signal.Cancel = true;
    stop.Cancel();
};

try
{
    switch (args)
    {
        case ["server", string prefix, string keytab, .. var options]:
            await ServeAsync(prefix, keytab, options, stop.Token);
            break;

        case ["client", string url, string configuration, string username, string realm, string keytab, .. var options]:
            await RequestAsync(url, configuration, username, realm, keytab, options, stop.Token);
            break;

        case ["demo", string prefix, string configuration, string realm, string keytab, string spn,
            string firstUser, string firstKeytab, string secondUser, string secondKeytab, .. var options]:
            await DemoAsync(prefix, configuration, realm, keytab, spn, [(firstUser, firstKeytab), (secondUser, secondKeytab)], options, stop.Token);
            break;

        case ["renew", string configuration, string username, string realm, string keytab, string servicePrincipal, .. var options]:
            await RenewAsync(configuration, username, realm, keytab, servicePrincipal, options, stop.Token);
            break;

        case ["--help"]:
            Console.WriteLine(usage);
            break;

        default:
            Console.Error.WriteLine(usage);
            return 2;
    }

    return 0;
}
catch (OperationCanceledException) when (stop.IsCancellationRequested)
{
    return 0;
}
catch (Exception exception)
{
    Console.Error.WriteLine(exception.Message);
    return 1;
}

static async Task ServeAsync(string prefix, string keytab, string[] arguments, CancellationToken token)
{
    var options = ParseOptions(arguments, ["--keytab-principal", "--cookie-name"], ["--insecure-cookie", "--show-ad", "--no-sessions"]);
    var showAd = options.ContainsKey("--show-ad");
    var insecure = options.ContainsKey("--insecure-cookie");
    var useSessions = !options.ContainsKey("--no-sessions");
    var listenUri = new Uri(prefix);
    if (listenUri.Scheme != "https" && (listenUri.Scheme != "http" || !listenUri.IsLoopback || !insecure && useSessions) || insecure && !listenUri.IsLoopback)
        throw new ArgumentException("Use an HTTPS listener or enable --insecure-cookie for loopback HTTP.");

    var service = LoadService(keytab, options.GetValueOrDefault("--keytab-principal"));
    var sessions = useSessions ? CreateSessions(options.GetValueOrDefault("--cookie-name") ?? "gokrb5", insecure) : null;

    using var listener = StartListener(listenUri);
    Console.Error.WriteLine($"Listening on {listenUri}");
    await ServeRequestsAsync(listener, service, sessions, showAd, token);
}

static KerberosService LoadService(string keytab, string? principal) => new KerberosService(Keytab.Load(keytab), new KerberosServiceOptions { KeytabPrincipal = principal, Logger = Console.Error.WriteLine });

static HttpListener StartListener(Uri listenUri)
{
    var listener = new HttpListener();
    try
    {
        listener.Prefixes.Add(listenUri.AbsoluteUri.TrimEnd('/') + "/");
        listener.Start();
        return listener;
    }
    catch
    {
        listener.Close();
        throw;
    }
}

static async Task ServeRequestsAsync(HttpListener listener, KerberosService service, KerberosCookieSessions? sessions, bool showAd, CancellationToken token)
{
    while (!token.IsCancellationRequested)
    {
        var context = await listener.GetContextAsync().WaitAsync(token);
        using var response = context.Response;
        await KerberosHttp.AuthenticateAsync(context, service, (request, identity, cancellationToken) => WriteIdentityAsync(request.Response, identity, showAd, cancellationToken), sessions, cancellationToken: token);
    }
}

static KerberosCookieSessions CreateSessions(string name, bool insecure)
{
    var signingValue = Environment.GetEnvironmentVariable("KERBEROS_HTTP_SIGNING_KEY");
    var encryptionValue = Environment.GetEnvironmentVariable("KERBEROS_HTTP_ENCRYPTION_KEY");
    if ((signingValue is null) != (encryptionValue is null))
        throw new ArgumentException("Set both Kerberos HTTP cookie keys or omit both.");

    var signing = signingValue is null ? RandomNumberGenerator.GetBytes(32) : Convert.FromBase64String(signingValue);
    var encryption = encryptionValue is null ? RandomNumberGenerator.GetBytes(32) : Convert.FromBase64String(encryptionValue);

    try
    {
        if (signing.Length < 32)
            throw new ArgumentException("The Kerberos HTTP signing key must contain at least 32 bytes.");

        return new KerberosCookieSessions(name, new KerberosCookieOptions { Secure = !insecure }, signing, encryption);
    }
    finally
    {
        CryptographicOperations.ZeroMemory(signing);
        CryptographicOperations.ZeroMemory(encryption);
    }
}

static async Task WriteIdentityAsync(HttpListenerResponse response, KerberosIdentity identity, bool showAd, CancellationToken token)
{
    var html = new StringBuilder("<html><h1>GOKRB5 Handler</h1><ul>");
    ListItem("Authenticated user", identity.Username);
    ListItem("User's realm", identity.Realm);
    ListItem("Authentication time", identity.AuthTime.ToString("O"));
    ListItem("Session ID", identity.SessionId.ToString());
    html.Append("</ul>");
    if (showAd)
    {
        html.Append("<h2>Group memberships</h2><ul>");
        foreach (var group in identity.Groups)
            html.Append("<li>").Append(WebUtility.HtmlEncode(group)).Append("</li>");

        html.Append("</ul>");
        if (identity.Credentials?.GetActiveDirectory() is { } ad)
        {
            var json = JsonSerializer.Serialize(ad, HttpJsonContext.Default.ActiveDirectoryCredentials);
            html.Append("<h2>Active Directory</h2><pre>").Append(WebUtility.HtmlEncode(json)).Append("</pre>");
        }
    }

    html.Append("</html>");

    var body = Encoding.UTF8.GetBytes(html.ToString());
    response.ContentType = "text/html; charset=utf-8";
    response.ContentLength64 = body.Length;
    await response.OutputStream.WriteAsync(body, token);

    void ListItem(string label, string value) => html.Append("<li>").Append(label).Append(": ").Append(WebUtility.HtmlEncode(value)).Append("</li>");
}

static async Task RequestAsync(string url, string config, string username, string realm, string keytab, string[] arguments, CancellationToken token)
{
    var options = ParseOptions(arguments, ["--spn", "--kdc"], ["--twice", "--fast", "--preemptive", "--body-only"]);
    var configuration = ConfigureClient(config, realm, options.GetValueOrDefault("--kdc"));
    await using var kerberos = LoadClient(username, realm, keytab, configuration, disableFast: !options.ContainsKey("--fast"));
    await kerberos.LoginAsync(token);

    await SendRequestsAsync(url, kerberos, options.GetValueOrDefault("--spn"),
        count: options.ContainsKey("--twice") ? 2 : 1, preemptive: options.ContainsKey("--preemptive"),
        options.ContainsKey("--body-only") ? ResponseOutput.BodyOnly : ResponseOutput.StatusAndBody, token);
}

static async Task DemoAsync(string prefix, string config, string realm, string keytab, string spn, (string Username, string Keytab)[] identities, string[] arguments, CancellationToken token)
{
    var options = ParseOptions(arguments, ["--keytab-principal", "--kdc"], ["--show-ad", "--no-fast"]);
    var listenUri = new Uri(prefix);
    if (!listenUri.IsLoopback || listenUri.Scheme is not ("http" or "https"))
        throw new ArgumentException("Use a loopback HTTP or HTTPS URI for the embedded HTTP demo.");

    var showAd = options.ContainsKey("--show-ad");
    var disableFast = showAd || options.ContainsKey("--no-fast");
    var configuration = ConfigureClient(config, realm, options.GetValueOrDefault("--kdc"));
    if (!showAd)
        configuration = configuration with { Defaults = configuration.Defaults with { NoAddresses = true } };

    var service = LoadService(keytab, options.GetValueOrDefault("--keytab-principal"));
    var insecure = listenUri.Scheme == "http";
    var sessions = showAd ? CreateSessions("gokrb5", insecure) : null;
    using var listener = StartListener(listenUri);
    var url = listener.Prefixes.Single();
    if (showAd)
        Console.WriteLine($"Listening on {url}");

    using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
    var server = ServeRequestsAsync(listener, service, sessions, showAd, stop.Token);
    var requests = RequestIdentitiesAsync(stop);
    await Task.WhenAny(server, requests);
    stop.Cancel();

    try
    {
        await Task.WhenAll(server, requests);
    }
    catch (OperationCanceledException) when (requests.IsCompletedSuccessfully)
    {
    }

    async Task RequestIdentitiesAsync(CancellationTokenSource stop)
    {
        foreach (var (username, clientKeytab) in identities)
        {
            await using var client = LoadClient(username, realm, clientKeytab, configuration, disableFast);
            await client.LoginAsync(stop.Token);
            await SendRequestsAsync(url, client, spn, count: showAd ? 2 : 1, preemptive: !showAd, ResponseOutput.Labelled, stop.Token);
        }
    }
}

static KerberosClient LoadClient(string username, string realm, string keytab, KerberosConfiguration configuration, bool disableFast)
    => KerberosClient.WithKeytab(username, realm, Keytab.Load(keytab), configuration, new KerberosClientOptions { DisablePaFxFast = disableFast, Logger = Console.Error.WriteLine });

static async Task SendRequestsAsync(string url, KerberosClient kerberos, string? spn, int count, bool preemptive, ResponseOutput output, CancellationToken token)
{
    using var client = new KerberosHttpClient(kerberos, spn);
    for (var i = 0; i < count; i++)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (preemptive)
            await KerberosHttp.SetAuthorizationAsync(request, kerberos, spn, token);

        using var response = await client.SendAsync(request, token);
        if (output == ResponseOutput.Labelled)
        {
            Console.WriteLine($"Response Code: {(int)response.StatusCode}");
            Console.WriteLine("Response Body:");
        }
        else if (output == ResponseOutput.StatusAndBody)
        {
            Console.WriteLine($"HTTP {(int)response.StatusCode}");
        }

        Console.WriteLine(await response.Content.ReadAsStringAsync(token));
        response.EnsureSuccessStatusCode();
    }
}

static async Task RenewAsync(string config, string username, string realm, string keytab, string servicePrincipal, string[] arguments, CancellationToken token)
{
    var options = ParseOptions(arguments, ["--kdc", "--interval", "--count"], ["--quiet"]);
    var quiet = options.ContainsKey("--quiet");
    var interval = KerberosConfiguration.ParseDuration(options.GetValueOrDefault("--interval") ?? "5m");
    if (interval <= TimeSpan.Zero)
        throw new ArgumentException("The renewal example interval must be positive.");

    int? count = null;
    if (options.GetValueOrDefault("--count") is { } requestCount)
    {
        if (!int.TryParse(requestCount, out var value) || value <= 0)
            throw new ArgumentException("The request count must be positive.");

        count = value;
    }

    var configuration = ConfigureClient(config, realm, options.GetValueOrDefault("--kdc"));
    await using var client = LoadClient(username, realm, keytab, configuration, disableFast: true);
    await client.LoginAsync(token);
    while (true)
    {
        try
        {
            var ticket = await client.GetServiceTicketAsync(servicePrincipal, token);
            try
            {
                if (!quiet)
                    Console.WriteLine($"{ticket.Ticket.Service}@{ticket.Ticket.Realm} expires at {ticket.EndTime:O}");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ticket.SessionKey.Value);
            }
        }
        catch (KerberosException exception)
        {
            if (count.HasValue)
                throw;

            Console.Error.WriteLine(exception.Message);
        }

        if (count.HasValue && --count == 0)
            return;

        await Task.Delay(interval, token);
    }
}

static KerberosConfiguration ConfigureClient(string path, string realm, string? endpoint)
{
    var configuration = KerberosConfiguration.Load(path);
    if (endpoint is null)
        return configuration;

    var selected = configuration.Realms.FirstOrDefault(value => value.Name == realm) ?? new KerberosRealmConfiguration(realm);
    return configuration with { Realms = [selected with { Kdcs = [endpoint] }, .. configuration.Realms.Where(value => value.Name != realm)] };
}

static Dictionary<string, string?> ParseOptions(string[] input, string[] values, string[] flags)
{
    var options = new Dictionary<string, string?>(StringComparer.Ordinal);
    for (var i = 0; i < input.Length; i++)
    {
        var name = input[i];
        string? value;
        if (flags.Contains(name))
            value = null;
        else if (values.Contains(name) && i + 1 < input.Length && !input[i + 1].StartsWith("--", StringComparison.Ordinal))
            value = input[++i];
        else
            throw new ArgumentException($"Unknown or incomplete option {name}.");

        if (!options.TryAdd(name, value))
            throw new ArgumentException($"Duplicate option {name}.");
    }

    return options;
}

enum ResponseOutput
{
    StatusAndBody,
    BodyOnly,
    Labelled,
}

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(ActiveDirectoryCredentials))]
internal sealed partial class HttpJsonContext : JsonSerializerContext;
