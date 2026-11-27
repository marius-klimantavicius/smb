using System.Formats.Asn1;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Kerberos;

public sealed record KerberosIdentity
{
    public string Username { get; init; }
    public string Realm { get; init; }
    public DateTimeOffset ValidUntil { get; init; }
    public IReadOnlyList<string> Groups { get; init; }

    public Guid SessionId { get; init; } = Guid.NewGuid();
    public KerberosCredentials? Credentials { get; internal init; }
    public DateTimeOffset AuthTime => Credentials?.AuthTime ?? default;

    public KerberosIdentity(string Username, string Realm, DateTimeOffset ValidUntil, IReadOnlyList<string> Groups)
    {
        this.Username = Username;
        this.Realm = Realm;
        this.ValidUntil = ValidUntil;
        this.Groups = Groups;
    }

    public void Deconstruct(
        out string Username,
        out string Realm,
        out DateTimeOffset ValidUntil,
        out IReadOnlyList<string> Groups)
    {
        Username = this.Username;
        Realm = this.Realm;
        ValidUntil = this.ValidUntil;
        Groups = this.Groups;
    }

    internal static KerberosIdentity FromAcceptance(KerberosAcceptance acceptance)
        => acceptance.Credentials is { } credentials
            ? FromCredentials(credentials)
            : new KerberosIdentity(acceptance.Username, acceptance.Realm, acceptance.ValidUntil, acceptance.Groups);

    internal static KerberosIdentity FromCredentials(KerberosCredentials credentials) =>
        new KerberosIdentity(credentials.Username, credentials.Realm, credentials.ValidUntil, credentials.AuthorizationAttributes.Where(credentials.IsAuthorized).ToArray())
        {
            SessionId = credentials.SessionId,
            Credentials = credentials
        };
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

    /// <summary>The session key reserved for verified Kerberos credentials in the Go gob format.</summary>
    public const string IdentitySessionKey = "github.com/jcmturner/gokrb5/v8/sessionCredentials";

    /// <summary>The unauthorized message before the HTTP error response adds its line feed.</summary>
    public const string UnauthorizedMessage = "Unauthorised.\n";

    private static readonly string incomplete = Negotiate(SpnegoState.AcceptIncomplete, Spnego.KerberosOid);
    private static readonly string reject = Negotiate(SpnegoState.Reject);

    public static async Task SetAuthorizationAsync(HttpRequestMessage request, KerberosClient client,
        string? servicePrincipal = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(servicePrincipal))
        {
            var uri = request.RequestUri ?? throw new ArgumentException("Request URI is required.", nameof(request));
            var host = uri.IdnHost.TrimEnd('.');
            if (!IPAddress.TryParse(host, out _))
            {
                try
                {
                    var entry = await Dns.GetHostEntryAsync(uri.IdnHost, AddressFamily.Unspecified, cancellationToken)
                        .ConfigureAwait(false);
                    host = entry.HostName.TrimEnd('.');
                }
                catch (SocketException)
                {
                    // The name in the URL can still identify the Kerberos service principal.
                }
            }

            host = host.ToLowerInvariant();
            servicePrincipal = "HTTP/" + host;
            var authorityHost = uri.HostNameType == UriHostNameType.IPv6 && !host.StartsWith('[') ? "[" + host + "]" : host;
            request.Headers.Host = uri.IsDefaultPort ? authorityHost : authorityHost + ":" + uri.Port;
        }

        client.WriteAutomaticLog("using SPN {0}", servicePrincipal);
        var context = await client.CreateSpnegoTokenAsync(servicePrincipal,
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
            KerberosIdentity? existing = null;
            try { existing = await sessions.FindAsync(context.Request, cancellationToken).ConfigureAwait(false); }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                service.Log($"{context.Request.RemoteEndPoint} - SPNEGO session read failed: {exception.Message}");
            }
            if (existing is not null && existing.ValidUntil > (clock ?? service.Clock).GetUtcNow())
            {
                service.Log($"{context.Request.RemoteEndPoint} - SPNEGO request served under session {existing.SessionId}");
                await handler(context, existing, cancellationToken).ConfigureAwait(false);
                return;
            }
        }

        var authorization = context.Request.Headers[AuthorizationHeader];
        if (authorization is null || !authorization.StartsWith(Scheme + " ", StringComparison.OrdinalIgnoreCase))
        {
            await ErrorAsync(context.Response, HttpStatusCode.Unauthorized, UnauthorizedMessage, Scheme, cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        var parameter = authorization[(Scheme.Length + 1)..];
        ApplicationRequest request;
        string? challenge = null;
        try
        {
            if (parameter.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('+' or '/' or '=' or '\r' or '\n')))
                throw new FormatException("Invalid Base64 in the Negotiate header.");
            request = ReadApplicationRequest(Convert.FromBase64String(parameter), out challenge);
        }
        catch (Exception exception) when (exception is FormatException or AsnContentException or KerberosException or OverflowException)
        {
            service.Log($"{context.Request.RemoteEndPoint} - SPNEGO validation error: {exception.Message}");
            await ErrorAsync(context.Response, HttpStatusCode.Unauthorized, UnauthorizedMessage, challenge ?? incomplete, cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        KerberosAcceptance acceptance;
        try { acceptance = service.Verify(request, context.Request.RemoteEndPoint?.Address); }
        catch (KerberosException exception)
        {
            service.Log($"{context.Request.RemoteEndPoint} - SPNEGO validation error: {exception.Message}");
            await ErrorAsync(context.Response, HttpStatusCode.Unauthorized, UnauthorizedMessage, reject, cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        CryptographicOperations.ZeroMemory(acceptance.SessionKey);
        var identity = KerberosIdentity.FromAcceptance(acceptance);
        if (sessions is not null)
        {
            try { await sessions.StoreAsync(context, identity, cancellationToken).ConfigureAwait(false); }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                service.Log($"{context.Request.RemoteEndPoint} - SPNEGO session creation failed: {exception.Message}");
                await ErrorAsync(context.Response, HttpStatusCode.InternalServerError, "Internal Server Error", null, cancellationToken)
                    .ConfigureAwait(false);
                return;
            }
            service.Log($"{context.Request.RemoteEndPoint} {identity.Username}@{identity.Realm} - SPNEGO new session ({identity.SessionId}) created");
        }
        context.Response.Headers[AuthenticateHeader] = Scheme + " " + Convert.ToBase64String(acceptance.OutputToken);
        service.Log($"{context.Request.RemoteEndPoint} {identity.Username}@{identity.Realm} - SPNEGO authentication succeeded");
        await handler(context, identity, cancellationToken).ConfigureAwait(false);
    }

    public static async Task<KerberosIdentity> AuthenticateBasicAsync(string authorization,
        string servicePrincipal, KerberosConfiguration configuration, KerberosService service,
        KerberosClientOptions? options = null, CancellationToken cancellationToken = default)
    {
        if (AuthenticationHeaderValue.TryParse(authorization, out var header) &&
            string.Equals(header.Scheme, "Basic", StringComparison.OrdinalIgnoreCase))
            authorization = header.Parameter ?? string.Empty;
        var bytes = Convert.FromBase64String(authorization);
        string principal;
        string password;
        try
        {
            var separator = bytes.AsSpan().IndexOf((byte)':');
            if (separator <= 0)
                throw new FormatException("Invalid Basic authentication value.");
            principal = Encoding.UTF8.GetString(bytes.AsSpan(0, separator));
            password = Encoding.UTF8.GetString(bytes.AsSpan(separator + 1));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
        var slash = principal.IndexOf('\\');
        if (slash >= 0)
            principal = principal[(slash + 1)..] + "@" + principal[..slash];
        var (name, realm) = PrincipalName.Parse(principal);
        if (realm.Length == 0)
            realm = configuration.Defaults.DefaultRealm;
        using var client = KerberosClient.WithPassword(name.ToString(), realm, password, configuration, options);
        var context = await client.CreateSpnegoTokenAsync(servicePrincipal,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        try
        {
            var accepted = service.Accept(context.Token);
            CryptographicOperations.ZeroMemory(accepted.SessionKey);
            return KerberosIdentity.FromAcceptance(accepted);
        }
        finally { CryptographicOperations.ZeroMemory(context.SessionKey.Value); }
    }

    private static ApplicationRequest ReadApplicationRequest(byte[] token, out string? challenge)
    {
        challenge = null;
        SpnegoInitialToken? initial;
        SpnegoResponseToken? response;
        try { (initial, response) = Spnego.Decode(token); }
        catch (AsnContentException)
        {
            var mechanismToken = KerberosMechanismToken.Decode(token);
            challenge = reject;
            return mechanismToken.Request ?? throw new AsnContentException("Expected a Kerberos application request.");
        }

        var mechanism = initial is null ? response?.SupportedMechanism : initial.Mechanisms.FirstOrDefault();
        if (!IsKerberos(mechanism))
        {
            challenge = reject;
            throw new AsnContentException("Unsupported SPNEGO mechanism.");
        }
        var mechanismBytes = initial?.MechanismToken ?? response?.ResponseToken;
        if (mechanismBytes is null)
            throw new AsnContentException("SPNEGO requires a Kerberos mechanism token.");
        challenge = reject;
        return Spnego.DecodeKerberosRequest(mechanismBytes);
    }

    private static bool IsKerberos(string? oid) => oid is Spnego.KerberosOid or Spnego.MicrosoftKerberosOid;

    private static string Negotiate(SpnegoState state, string? mechanism = null)
        => Scheme + " " + Convert.ToBase64String(new SpnegoResponseToken(state, mechanism).Encode());

    private static async Task ErrorAsync(HttpListenerResponse response, HttpStatusCode status, string message,
        string? authenticate, CancellationToken cancellationToken)
    {
        response.StatusCode = (int)status;
        if (authenticate is not null)
            response.Headers[AuthenticateHeader] = authenticate;
        response.Headers["X-Content-Type-Options"] = "nosniff";
        response.ContentType = "text/plain; charset=utf-8";
        var bytes = Encoding.UTF8.GetBytes(message + "\n");
        response.ContentLength64 = bytes.Length;
        await response.OutputStream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
    }
}

public sealed class KerberosHttpClient : IDisposable
{
    private const int RedirectLimit = 10;
    private static readonly Comparer<byte[]> Utf8ByteOrder = Comparer<byte[]>.Create(
        static (left, right) => left.AsSpan().SequenceCompareTo(right));
    private readonly KerberosClient _kerberos;
    private readonly string? _servicePrincipal;
    private readonly HttpClient _http;
    private readonly bool _ownsClient;
    private readonly Lock _redirectLock = new Lock();
    // gokrb5 stops at the tenth redirect across all requests made by this client.
    private int _redirectsRemaining = RedirectLimit - 1;

    /// <summary>Gets the HTTP client used to send requests, including its default headers and timeout.</summary>
    /// <remarks>The wrapper disposes the HTTP client it creates. A supplied client remains owned by the caller.</remarks>
    public HttpClient HttpClient => _http;

    /// <summary>Inspects the proposed next request and the response that triggered the redirect.</summary>
    /// <remarks>
    /// Return true to follow, or false to return the readable response to the sender. Throwing rejects
    /// the redirect. The response's RequestMessage is the preceding hop. The callback runs before
    /// the lifetime limit and may edit the next request. A method rewrite presents an empty body
    /// before replay. Concurrent sends can invoke the callback concurrently.
    /// </remarks>
    public Func<HttpRequestMessage, HttpResponseMessage, bool>? CheckRedirect { get; init; }

    /// <summary>Creates an HTTP client that answers Kerberos challenges and follows redirects.</summary>
    /// <remarks>
    /// The first nine redirects are followed across all requests on this instance.
    /// When supplying a transport, disable its automatic redirects and use a separate cookie jar per Kerberos identity.
    /// </remarks>
    public KerberosHttpClient(KerberosClient kerberos, string? servicePrincipal = null, HttpClient? http = null)
    {
        ArgumentNullException.ThrowIfNull(kerberos);
        _kerberos = kerberos;
        _servicePrincipal = servicePrincipal;
        _ownsClient = http is null;
        _http = http ?? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    /// <summary>Sends a request and answers at most one bare Negotiate challenge per redirect hop.</summary>
    /// <remarks>Returns a repeated bare 401 after sending a Negotiate authorization header.</remarks>
    public async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var payload = request.Content is null ? null : await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        var current = request;
        var authenticated = request.Headers.Authorization?.Scheme.Equals(KerberosHttp.Scheme, StringComparison.OrdinalIgnoreCase) == true;
        Uri? firstOrigin = null;
        var sameOriginChain = true;
        var rewrittenBody = false;
        try
        {
            while (true)
            {
                var response = await _http.SendAsync(current, cancellationToken).ConfigureAwait(false);
                firstOrigin ??= current.RequestUri;
                if (!authenticated && IsNegotiateChallenge(response) &&
                    (string.IsNullOrEmpty(_servicePrincipal) ||
                        firstOrigin is not null && current.RequestUri is { } currentUri && SameOrigin(firstOrigin, currentUri)))
                {
                    response.Dispose();
                    var retry = Copy(current, current.Method, current.RequestUri, payload, rewrittenBody);
                    if (current != request)
                        current.Dispose();
                    current = retry;
                    await KerberosHttp.SetAuthorizationAsync(current, _kerberos, _servicePrincipal, cancellationToken).ConfigureAwait(false);
                    authenticated = true;
                    continue;
                }

                var source = current.RequestUri;
                if (source is null || !IsRedirect(response.StatusCode) || response.Headers.Location is not { } location ||
                    !Uri.TryCreate(source, location, out var target) || target.Scheme is not ("http" or "https") ||
                    source.Scheme == "https" && target.Scheme == "http")
                    return response;

                var status = response.StatusCode;
                var sameOrigin = SameOrigin(source, target);
                sameOriginChain &= sameOrigin;
                var rewritesMethod = status is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther;
                // gokrb5 restores the body reader after a method rewrite without restoring Go's GetBody callback.
                if (!rewritesMethod && rewrittenBody && sameOriginChain)
                    return response;

                var method = current.Method;
                if (rewritesMethod)
                    method = method == HttpMethod.Head ? HttpMethod.Head : HttpMethod.Get;
                if (!sameOriginChain && (rewritesMethod || rewrittenBody))
                    payload = null;
                rewrittenBody = payload is not null && (rewritesMethod || rewrittenBody);
                var redirect = Copy(current, method, target, payload, rewrittenBody);
                try
                {
                    if (!sameOrigin)
                    {
                        redirect.Headers.Authorization = null;
                        redirect.Headers.ProxyAuthorization = null;
                        redirect.Headers.Remove("Cookie");
                    }
                    if (CheckRedirect is { } check)
                    {
                        response.RequestMessage ??= current;
                        if (!AllowRedirect(check, redirect, response, payload, rewritesMethod))
                        {
                            redirect.Dispose();
                            return response;
                        }
                        cancellationToken.ThrowIfCancellationRequested();
                        if (redirect.RequestUri is not { IsAbsoluteUri: true } next ||
                            next.Scheme is not ("http" or "https") || source.Scheme == "https" && next.Scheme == "http")
                            throw new HttpRequestException("The redirect callback selected an unsupported destination.");
                        if (!SameOrigin(source, next))
                        {
                            sameOriginChain = false;
                            redirect.Headers.Remove("Cookie");
                        }
                        if (!sameOriginChain && (rewritesMethod || rewrittenBody))
                        {
                            redirect.Content?.Dispose();
                            redirect.Content = null;
                            payload = null;
                            rewrittenBody = false;
                        }
                        else if (payload is null && redirect.Content is { } supplied)
                        {
                            payload = await supplied.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
                            // A body supplied by CheckRedirect has no Go GetBody replay function.
                            rewrittenBody = payload.Length != 0;
                        }
                    }
                    lock (_redirectLock)
                    {
                        if (_redirectsRemaining == 0)
                            throw new HttpRequestException($"Stopped after {RedirectLimit} HTTP redirects.", null, status);
                        _redirectsRemaining--;
                    }
                    redirect.Headers.Authorization = null;
                    redirect.Headers.ProxyAuthorization = null;
                    redirect.Headers.Host = null;
                    if (payload is null && current.Content is not null)
                        redirect.Headers.TransferEncoding.Clear();
                }
                catch
                {
                    redirect.Dispose();
                    response.Dispose();
                    throw;
                }
                response.Dispose();
                if (current != request)
                    current.Dispose();
                current = redirect;
                authenticated = false;
            }
        }
        finally
        {
            if (current != request)
                current.Dispose();
        }
    }

    public Task<HttpResponseMessage> GetAsync(Uri uri, CancellationToken cancellationToken = default)
        => SendOwnedAsync(new HttpRequestMessage(HttpMethod.Get, uri), cancellationToken);

    public Task<HttpResponseMessage> HeadAsync(Uri uri, CancellationToken cancellationToken = default)
        => SendOwnedAsync(new HttpRequestMessage(HttpMethod.Head, uri), cancellationToken);

    public Task<HttpResponseMessage> PostAsync(Uri uri, HttpContent content, CancellationToken cancellationToken = default)
        => SendOwnedAsync(new HttpRequestMessage(HttpMethod.Post, uri) { Content = content }, cancellationToken);

    public Task<HttpResponseMessage> PostFormAsync(Uri uri, IEnumerable<KeyValuePair<string, string>> values,
        CancellationToken cancellationToken = default)
    {
        // Go sorts string keys by byte order. OrderBy keeps the input order of values for each key.
        var ordered = values.OrderBy(static field => Encoding.UTF8.GetBytes(field.Key ?? string.Empty), Utf8ByteOrder);
        return PostAsync(uri, new FormUrlEncodedContent(ordered), cancellationToken);
    }

    public void Dispose()
    {
        if (_ownsClient)
            _http.Dispose();
    }

    private static bool AllowRedirect(Func<HttpRequestMessage, HttpResponseMessage, bool> check,
        HttpRequestMessage redirect, HttpResponseMessage response, byte[]? payload, bool rewritesMethod)
    {
        var replay = redirect.Content;
        // Go gives the callback a separate reader on a 307/308 and no reader after a method rewrite.
        using var preview = !rewritesMethod && replay is not null && payload is not null ? new ByteArrayContent(payload) : null;
        if (preview is not null && replay is not null)
            foreach (var header in replay.Headers)
                preview.Headers.TryAddWithoutValidation(header.Key, header.Value);
        redirect.Content = preview;
        try
        {
            return check(redirect, response);
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            throw new HttpRequestException("The application rejected the HTTP redirect.", error, response.StatusCode);
        }
        finally
        {
            // gokrb5 restores the original reader after the callback whenever the source had a body.
            if (replay is not null)
            {
                if (preview is not null)
                {
                    replay.Headers.Clear();
                    foreach (var header in preview.Headers)
                        replay.Headers.TryAddWithoutValidation(header.Key, header.Value);
                }
                if (redirect.Content != preview)
                    redirect.Content?.Dispose();
                redirect.Content = replay;
            }
        }
    }

    private static bool IsNegotiateChallenge(HttpResponseMessage response)
        => response.StatusCode == HttpStatusCode.Unauthorized && response.Headers.WwwAuthenticate.Any(value =>
            string.Equals(value.Scheme, KerberosHttp.Scheme, StringComparison.OrdinalIgnoreCase) &&
            string.IsNullOrEmpty(value.Parameter));

    private static bool IsRedirect(HttpStatusCode status)
        => status is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect;

    private static bool SameOrigin(Uri first, Uri second)
        => first.Scheme == second.Scheme && first.Port == second.Port &&
            string.Equals(first.IdnHost, second.IdnHost, StringComparison.OrdinalIgnoreCase);

    private static HttpRequestMessage Copy(HttpRequestMessage original, HttpMethod method, Uri? uri, byte[]? payload, bool rewrittenBody)
    {
        var copy = new HttpRequestMessage(method, uri)
        {
            Version = original.Version,
            VersionPolicy = original.VersionPolicy,
            Content = payload is null ? null : rewrittenBody && payload.Length != 0
                ? new UnknownLengthContent(payload) : new ByteArrayContent(payload)
        };
        foreach (var option in original.Options)
            copy.Options.Set(new HttpRequestOptionsKey<object?>(option.Key), option.Value);
        foreach (var header in original.Headers)
            copy.Headers.TryAddWithoutValidation(header.Key, header.Value);
        if (payload is not null && copy.Content is { } content)
        {
            if (original.Content is not null)
                foreach (var header in original.Content.Headers)
                {
                    if (rewrittenBody && header.Key is ("Content-Encoding" or "Content-Language" or "Content-Length" or "Content-Location" or "Content-Type"))
                        continue;
                    content.Headers.TryAddWithoutValidation(header.Key, header.Value);
                }
            if (rewrittenBody)
            {
                copy.Headers.TransferEncoding.Clear();
                if (payload.Length == 0 && !content.Headers.Any())
                {
                    content.Dispose();
                    copy.Content = null;
                }
            }
        }
        return copy;
    }

    private async Task<HttpResponseMessage> SendOwnedAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        using (request)
            return await SendAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private sealed class UnknownLengthContent : ByteArrayContent
    {
        public UnknownLengthContent(byte[] payload) : base(payload) { }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}
