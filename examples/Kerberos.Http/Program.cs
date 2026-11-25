using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Smb.Kerberos;

const string usage = """
    server LISTEN_URI SERVICE_KEYTAB [--keytab-principal PRINCIPAL] [--cookie-name NAME]
        [--insecure-cookie] [--show-ad] [--no-sessions]
    client URL KRB5_CONF USER REALM CLIENT_KEYTAB [--spn SPN] [--kdc ENDPOINT] [--twice] [--fast] [--preemptive]
    renew KRB5_CONF USER REALM CLIENT_KEYTAB SERVICE_PRINCIPAL [--kdc ENDPOINT] [--interval DURATION] [--count COUNT]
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
    bool showAd = options.ContainsKey("--show-ad");
    bool insecure = options.ContainsKey("--insecure-cookie");
    Uri listenUri = new(prefix);
    if (listenUri.Scheme != "https" && (listenUri.Scheme != "http" || !listenUri.IsLoopback ||
        !insecure && !options.ContainsKey("--no-sessions")) || insecure && !listenUri.IsLoopback)
        throw new ArgumentException("Use an HTTPS listener or enable --insecure-cookie for loopback HTTP.");

    var service = new KerberosService(Keytab.Load(keytab), new()
    {
        KeytabPrincipal = options.GetValueOrDefault("--keytab-principal"),
        Logger = Console.Error.WriteLine
    });
    KerberosCookieSessions? sessions = options.ContainsKey("--no-sessions")
        ? null
        : CreateSessions(options.GetValueOrDefault("--cookie-name") ?? "gokrb5", insecure);

    using var listener = new HttpListener();
    listener.Prefixes.Add(listenUri.AbsoluteUri.TrimEnd('/') + "/");
    listener.Start();
    Console.Error.WriteLine($"Listening on {listenUri}");
    while (!token.IsCancellationRequested)
    {
        HttpListenerContext context = await listener.GetContextAsync().WaitAsync(token);
        using HttpListenerResponse response = context.Response;
        await KerberosHttp.AuthenticateAsync(context, service, (request, identity, cancellationToken) =>
            WriteIdentityAsync(request.Response, identity, showAd, cancellationToken), sessions, cancellationToken: token);
    }
}

static KerberosCookieSessions CreateSessions(string name, bool insecure)
{
    string? signingValue = Environment.GetEnvironmentVariable("KERBEROS_HTTP_SIGNING_KEY");
    string? encryptionValue = Environment.GetEnvironmentVariable("KERBEROS_HTTP_ENCRYPTION_KEY");
    if ((signingValue is null) != (encryptionValue is null))
        throw new ArgumentException("Set both Kerberos HTTP cookie keys or omit both.");
    byte[] signing = signingValue is null ? RandomNumberGenerator.GetBytes(32) : Convert.FromBase64String(signingValue);
    byte[] encryption = encryptionValue is null ? RandomNumberGenerator.GetBytes(32) : Convert.FromBase64String(encryptionValue);
    try
    {
        if (signing.Length < 32)
            throw new ArgumentException("The Kerberos HTTP signing key must contain at least 32 bytes.");
        return new(name, new KerberosCookieOptions { Secure = !insecure }, signing, encryption);
    }
    finally
    {
        CryptographicOperations.ZeroMemory(signing);
        CryptographicOperations.ZeroMemory(encryption);
    }
}

static async Task WriteIdentityAsync(HttpListenerResponse response, KerberosIdentity identity, bool showAd, CancellationToken token)
{
    StringBuilder html = new("<html><h1>GOKRB5 Handler</h1><ul>");
    ListItem("Authenticated user", identity.Username);
    ListItem("User's realm", identity.Realm);
    ListItem("Authentication time", identity.AuthTime.ToString("O"));
    ListItem("Session ID", identity.SessionId.ToString());
    html.Append("</ul>");
    if (showAd)
    {
        html.Append("<h2>Group memberships</h2><ul>");
        foreach (string group in identity.Groups)
            html.Append("<li>").Append(WebUtility.HtmlEncode(group)).Append("</li>");
        html.Append("</ul>");
        if (identity.Credentials?.GetActiveDirectory() is { } ad)
        {
            html.Append("<h2>Active Directory</h2><pre>")
                .Append(WebUtility.HtmlEncode(JsonSerializer.Serialize(ad, new JsonSerializerOptions { WriteIndented = true })))
                .Append("</pre>");
        }
    }
    html.Append("</html>");
    byte[] body = Encoding.UTF8.GetBytes(html.ToString());
    response.ContentType = "text/html; charset=utf-8";
    response.ContentLength64 = body.Length;
    await response.OutputStream.WriteAsync(body, token);

    void ListItem(string label, string value)
        => html.Append("<li>").Append(label).Append(": ").Append(WebUtility.HtmlEncode(value)).Append("</li>");
}

static async Task RequestAsync(string url, string config, string username, string realm, string keytab,
    string[] arguments, CancellationToken token)
{
    var options = ParseOptions(arguments, ["--spn", "--kdc"], ["--twice", "--fast", "--preemptive"]);
    KerberosConfiguration configuration = ConfigureClient(config, realm, options.GetValueOrDefault("--kdc"));
    using var kerberos = KerberosClient.WithKeytab(username, realm, Keytab.Load(keytab), configuration, new()
    {
        DisablePaFxFast = !options.ContainsKey("--fast"),
        Logger = Console.Error.WriteLine
    });
    await kerberos.LoginAsync(token);
    string? spn = options.GetValueOrDefault("--spn");
    using var client = new KerberosHttpClient(kerberos, spn);
    int requests = options.ContainsKey("--twice") ? 2 : 1;
    for (int i = 0; i < requests; i++)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (options.ContainsKey("--preemptive"))
            await KerberosHttp.SetAuthorizationAsync(request, kerberos, spn, token);
        using HttpResponseMessage response = await client.SendAsync(request, token);
        Console.WriteLine($"HTTP {(int)response.StatusCode}");
        Console.WriteLine(await response.Content.ReadAsStringAsync(token));
        response.EnsureSuccessStatusCode();
    }
}

static async Task RenewAsync(string config, string username, string realm, string keytab, string servicePrincipal,
    string[] arguments, CancellationToken token)
{
    var options = ParseOptions(arguments, ["--kdc", "--interval", "--count"], []);
    var interval = KerberosConfiguration.ParseDuration(options.GetValueOrDefault("--interval") ?? "5m");
    if (interval <= TimeSpan.Zero)
        throw new ArgumentException("The renewal example interval must be positive.");
    int? count = null;
    if (options.GetValueOrDefault("--count") is { } requestCount)
    {
        if (!int.TryParse(requestCount, out int value) || value <= 0)
            throw new ArgumentException("The request count must be positive.");
        count = value;
    }

    KerberosConfiguration configuration = ConfigureClient(config, realm, options.GetValueOrDefault("--kdc"));
    await using var client = KerberosClient.WithKeytab(username, realm, Keytab.Load(keytab), configuration,
        new() { DisablePaFxFast = true, Logger = Console.Error.WriteLine });
    await client.LoginAsync(token);
    using var timer = new PeriodicTimer(interval);
    int attempts = 0;
    do
    {
        try
        {
            KerberosServiceTicket ticket = await client.GetServiceTicketAsync(servicePrincipal, token);
            try { Console.WriteLine($"{ticket.Ticket.Service}@{ticket.Ticket.Realm} expires at {ticket.EndTime:O}"); }
            finally { CryptographicOperations.ZeroMemory(ticket.SessionKey.Value); }
        }
        catch (KerberosException exception)
        {
            if (count.HasValue)
                throw;
            Console.Error.WriteLine(exception.Message);
        }
        attempts++;
    }
    while ((!count.HasValue || attempts < count.Value) && await timer.WaitForNextTickAsync(token));
}

static KerberosConfiguration ConfigureClient(string path, string realm, string? endpoint)
{
    KerberosConfiguration configuration = KerberosConfiguration.Load(path);
    if (endpoint is null)
        return configuration;

    KerberosRealmConfiguration selected = configuration.Realms.FirstOrDefault(value => value.Name == realm)
        ?? new KerberosRealmConfiguration(realm);
    return configuration with
    {
        Realms = [selected with { Kdcs = [endpoint] }, .. configuration.Realms.Where(value => value.Name != realm)]
    };
}

static Dictionary<string, string?> ParseOptions(string[] input, string[] values, string[] flags)
{
    var options = new Dictionary<string, string?>(StringComparer.Ordinal);
    for (int i = 0; i < input.Length; i++)
    {
        string name = input[i];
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
