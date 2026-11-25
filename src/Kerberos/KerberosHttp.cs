using System.Formats.Asn1;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Kerberos;

public sealed record KerberosIdentity(string Username, string Realm, DateTimeOffset ValidUntil, IReadOnlyList<string> Groups)
{
    public Guid SessionId { get; init; } = Guid.NewGuid();

    internal static KerberosIdentity FromAcceptance(KerberosAcceptance acceptance)
        => new(acceptance.Username, acceptance.Realm, acceptance.ValidUntil, acceptance.Groups);
}

public interface IKerberosHttpSessions
{
    ValueTask<KerberosIdentity?> FindAsync(HttpListenerRequest request, CancellationToken cancellationToken);
    ValueTask StoreAsync(HttpListenerContext context, KerberosIdentity identity, CancellationToken cancellationToken);
}

public static class KerberosHttp
{
    public const string Scheme = "Negotiate";
    public const string AuthorizationHeader = "Authorization";
    public const string AuthenticateHeader = "WWW-Authenticate";
    private const string UnauthorizedMessage = "Unauthorised.\n\n";

    public static async Task SetAuthorizationAsync(HttpRequestMessage request, KerberosClient client,
        string? servicePrincipal = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(servicePrincipal))
        {
            Uri uri = request.RequestUri ?? throw new ArgumentException("Request URI is required.", nameof(request));
            servicePrincipal = "HTTP/" + uri.IdnHost.TrimEnd('.').ToLowerInvariant();
        }

        KerberosClientContext context = await client.CreateSpnegoTokenAsync(servicePrincipal,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        try
        {
            request.Headers.Authorization = new AuthenticationHeaderValue(Scheme, Convert.ToBase64String(context.Token));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(context.SessionKey.Value);
        }
    }

    public static async Task AuthenticateAsync(HttpListenerContext context, KerberosService service,
        Func<HttpListenerContext, KerberosIdentity, CancellationToken, Task> handler,
        IKerberosHttpSessions? sessions = null, TimeProvider? clock = null, CancellationToken cancellationToken = default)
    {
        if (sessions is not null)
        {
            KerberosIdentity? existing = await sessions.FindAsync(context.Request, cancellationToken).ConfigureAwait(false);
            if (existing is not null && existing.ValidUntil > (clock ?? TimeProvider.System).GetUtcNow())
            {
                await handler(context, existing, cancellationToken).ConfigureAwait(false);
                return;
            }
        }

        if (!AuthenticationHeaderValue.TryParse(context.Request.Headers[AuthorizationHeader], out var header) ||
            !string.Equals(header.Scheme, Scheme, StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
        {
            await UnauthorizedAsync(context.Response, Scheme, cancellationToken).ConfigureAwait(false);
            return;
        }

        byte[] token;
        try { token = Convert.FromBase64String(header.Parameter); }
        catch (FormatException)
        {
            await UnauthorizedAsync(context.Response, Negotiate(SpnegoState.AcceptIncomplete, Spnego.KerberosOid), cancellationToken).ConfigureAwait(false);
            return;
        }

        try
        {
            var (initial, response) = Spnego.Decode(token);
            bool hasKerberos = initial?.Mechanisms.Any(IsKerberos) ?? IsKerberos(response?.SupportedMechanism);
            if (!hasKerberos)
            {
                await UnauthorizedAsync(context.Response, Negotiate(SpnegoState.Reject), cancellationToken).ConfigureAwait(false);
                return;
            }
            if (initial?.MechanismToken is null && response?.ResponseToken is null)
            {
                await UnauthorizedAsync(context.Response, Negotiate(SpnegoState.AcceptIncomplete, Spnego.KerberosOid), cancellationToken).ConfigureAwait(false);
                return;
            }
        }
        catch (AsnContentException)
        {
            try { Spnego.DecodeKerberosRequest(token); }
            catch (Exception exception) when (exception is AsnContentException or KerberosException or OverflowException)
            {
                await UnauthorizedAsync(context.Response, Negotiate(SpnegoState.AcceptIncomplete, Spnego.KerberosOid), cancellationToken).ConfigureAwait(false);
                return;
            }
        }

        KerberosAcceptance acceptance;
        try { acceptance = service.Accept(token, context.Request.RemoteEndPoint?.Address); }
        catch (KerberosException)
        {
            await UnauthorizedAsync(context.Response, Negotiate(SpnegoState.Reject), cancellationToken).ConfigureAwait(false);
            return;
        }

        KerberosIdentity identity = KerberosIdentity.FromAcceptance(acceptance);
        CryptographicOperations.ZeroMemory(acceptance.SessionKey);
        if (sessions is not null)
            await sessions.StoreAsync(context, identity, cancellationToken).ConfigureAwait(false);
        context.Response.Headers[AuthenticateHeader] = Scheme + " " + Convert.ToBase64String(acceptance.OutputToken);
        await handler(context, identity, cancellationToken).ConfigureAwait(false);
    }

    public static async Task<KerberosIdentity> AuthenticateBasicAsync(string authorization,
        string servicePrincipal, KerberosConfiguration configuration, KerberosService service,
        KerberosClientOptions? options = null, CancellationToken cancellationToken = default)
    {
        if (AuthenticationHeaderValue.TryParse(authorization, out var header) &&
            string.Equals(header.Scheme, "Basic", StringComparison.OrdinalIgnoreCase))
            authorization = header.Parameter ?? string.Empty;
        byte[] bytes = Convert.FromBase64String(authorization);
        string principal;
        string password;
        try
        {
            int separator = bytes.AsSpan().IndexOf((byte)':');
            if (separator <= 0)
                throw new FormatException("Invalid Basic authentication value.");
            principal = Encoding.UTF8.GetString(bytes.AsSpan(0, separator));
            password = Encoding.UTF8.GetString(bytes.AsSpan(separator + 1));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
        int slash = principal.IndexOf('\\');
        if (slash >= 0)
            principal = principal[(slash + 1)..] + "@" + principal[..slash];
        var (name, realm) = PrincipalName.Parse(principal);
        if (realm.Length == 0)
            realm = configuration.Defaults.DefaultRealm;
        using var client = KerberosClient.WithPassword(name.ToString(), realm, password, configuration, options);
        KerberosClientContext context = await client.CreateSpnegoTokenAsync(servicePrincipal,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        try
        {
            KerberosAcceptance accepted = service.Accept(context.Token);
            CryptographicOperations.ZeroMemory(accepted.SessionKey);
            return KerberosIdentity.FromAcceptance(accepted);
        }
        finally { CryptographicOperations.ZeroMemory(context.SessionKey.Value); }
    }

    private static bool IsKerberos(string? oid) => oid is Spnego.KerberosOid or Spnego.MicrosoftKerberosOid;

    private static string Negotiate(SpnegoState state, string? mechanism = null)
        => Scheme + " " + Convert.ToBase64String(new SpnegoResponseToken(state, mechanism).Encode());

    private static async Task UnauthorizedAsync(HttpListenerResponse response, string authenticate, CancellationToken cancellationToken)
    {
        response.StatusCode = (int)HttpStatusCode.Unauthorized;
        response.Headers[AuthenticateHeader] = authenticate;
        response.ContentType = "text/plain; charset=utf-8";
        byte[] bytes = Encoding.UTF8.GetBytes(UnauthorizedMessage);
        response.ContentLength64 = bytes.Length;
        await response.OutputStream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
    }
}

public sealed class KerberosHttpClient : IDisposable
{
    private readonly KerberosClient kerberos;
    private readonly string? servicePrincipal;
    private readonly HttpClient http;
    private readonly bool ownsClient;

    public KerberosHttpClient(KerberosClient kerberos, string? servicePrincipal = null, HttpClient? http = null)
    {
        this.kerberos = kerberos;
        this.servicePrincipal = servicePrincipal;
        ownsClient = http is null;
        this.http = http ?? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
    }

    public async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        byte[]? payload = request.Content is null ? null : await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        HttpResponseMessage response = await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.Unauthorized ||
            !response.Headers.WwwAuthenticate.Any(value => string.Equals(value.Scheme, KerberosHttp.Scheme, StringComparison.OrdinalIgnoreCase)))
            return response;

        response.Dispose();
        using var retry = new HttpRequestMessage(request.Method, request.RequestUri)
        {
            Version = request.Version,
            VersionPolicy = request.VersionPolicy,
            Content = payload is null ? null : new ByteArrayContent(payload)
        };
        foreach (var header in request.Headers)
            retry.Headers.TryAddWithoutValidation(header.Key, header.Value);
        if (request.Content is not null && retry.Content is not null)
            foreach (var header in request.Content.Headers)
                retry.Content.Headers.TryAddWithoutValidation(header.Key, header.Value);

        await KerberosHttp.SetAuthorizationAsync(retry, kerberos, servicePrincipal, cancellationToken).ConfigureAwait(false);
        return await http.SendAsync(retry, cancellationToken).ConfigureAwait(false);
    }

    public Task<HttpResponseMessage> GetAsync(Uri uri, CancellationToken cancellationToken = default)
        => SendOwnedAsync(new(HttpMethod.Get, uri), cancellationToken);

    public Task<HttpResponseMessage> HeadAsync(Uri uri, CancellationToken cancellationToken = default)
        => SendOwnedAsync(new(HttpMethod.Head, uri), cancellationToken);

    public Task<HttpResponseMessage> PostAsync(Uri uri, HttpContent content, CancellationToken cancellationToken = default)
        => SendOwnedAsync(new(HttpMethod.Post, uri) { Content = content }, cancellationToken);

    public Task<HttpResponseMessage> PostFormAsync(Uri uri, IEnumerable<KeyValuePair<string, string>> values,
        CancellationToken cancellationToken = default)
        => PostAsync(uri, new FormUrlEncodedContent(values), cancellationToken);

    private async Task<HttpResponseMessage> SendOwnedAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        using (request)
            return await SendAsync(request, cancellationToken).ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (ownsClient)
            http.Dispose();
    }
}
