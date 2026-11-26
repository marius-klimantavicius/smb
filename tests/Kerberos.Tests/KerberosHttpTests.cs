using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;

internal static class KerberosHttpTests
{
    private const string CookieName = "gokrb5";
    private const string Completed = "Negotiate oRQwEqADCgEAoQsGCSqGSIb3EgECAg==";
    private const string Incomplete = "Negotiate oRQwEqADCgEBoQsGCSqGSIb3EgECAg==";
    private const string Rejected = "Negotiate oQcwBaADCgEC";
    private const string CachedService = "HTTP/host.test.gokrb5";
    private static readonly DateTimeOffset CachedTicketTime = DateTimeOffset.FromUnixTimeSeconds(1499880399);
    private static byte[] FixtureSigningKey => "fixture-only-authentication-key!"u8.ToArray();
    private static byte[] FixtureEncryptionKey => "fixture-AES-key!"u8.ToArray();

    public static async Task RunAsync(CredentialCache cache)
    {
        await CheckGoCookiesAsync();
        await CheckKeyedCookiesAsync();
        await CheckKeyedAuthenticationAsync(cache);
        await CheckRepeatedChallengeAsync(cache);
        await CheckChallengeAsync(null, "Negotiate");
        await CheckChallengeAsync("Basic QQ==", "Negotiate");
        await CheckChallengeAsync("Negotiate !", Incomplete);
        await CheckChallengeAsync("Negotiate " + Convert.ToBase64String(new SpnegoInitialToken([Spnego.KerberosOid], null).Encode()), Incomplete);
        await CheckChallengeAsync("Negotiate " + Convert.ToBase64String(new SpnegoInitialToken(["1.3.6.1.4.1.311.2.2.10", Spnego.KerberosOid], null).Encode()), Rejected);
        await CheckRedirectsAsync();
        await CheckRedirectReplayAsync();
        await CheckRedirectLifetimeAsync();
        await CheckPostFormAsync();
    }

    private static async Task CheckGoCookiesAsync()
    {
        string[] lines = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Reference", "http-cookies.txt"));
        DateTimeOffset issued = DateTimeOffset.FromUnixTimeSeconds(long.Parse(lines[0].Split(' ')[0]));
        string sessionId = lines[0].Split(' ')[1];
        var clock = new TestClock(issued.AddMinutes(1));
        var options = new KerberosCookieOptions { Secure = false, TimeProvider = clock };
        var service = new KerberosService(ServiceKeytab(), new() { TimeProvider = clock });
        var sessions = new KerberosCookieSessions(CookieName, options,
            "unused-current-signing-key"u8.ToArray(), FixtureEncryptionKey,
            FixtureSigningKey, FixtureEncryptionKey, FixtureSigningKey);
        using var host = new LoopbackServer(service, sessions);
        using var client = new HttpClient(new HttpClientHandler { UseCookies = false });
        foreach (string line in lines)
        {
            string value = line.Split(' ')[2];
            using var response = await host.SendAsync(client, cookie: CookieName + "=" + value);
            Equal(HttpStatusCode.OK, response.StatusCode);
            Equal(false, response.Headers.Contains(KerberosHttp.AuthenticateHeader));
            Equal($"http-fixture|{sessionId}|Fixture Account|1000|True|False", await response.Content.ReadAsStringAsync());
        }

        string encrypted = lines[1].Split(' ')[2];
        string tampered = (encrypted[0] == 'A' ? "B" : "A") + encrypted[1..];
        using (HttpResponseMessage response = await host.SendAsync(client, cookie: CookieName + "=" + tampered))
            Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        using (var renamed = new LoopbackServer(service, new KerberosCookieSessions("other", options, FixtureSigningKey, FixtureEncryptionKey)))
        using (HttpResponseMessage response = await renamed.SendAsync(client, cookie: "other=" + encrypted))
            Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        using (var shortLived = new LoopbackServer(service, new KerberosCookieSessions(CookieName,
            options with { MaxAge = TimeSpan.FromSeconds(30) }, FixtureSigningKey, FixtureEncryptionKey)))
        using (HttpResponseMessage response = await shortLived.SendAsync(client, cookie: CookieName + "=" + encrypted))
            Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        using (var young = new LoopbackServer(service, new KerberosCookieSessions(CookieName,
            options with { MinAge = TimeSpan.FromMinutes(2) }, FixtureSigningKey, FixtureEncryptionKey)))
        using (HttpResponseMessage response = await young.SendAsync(client, cookie: CookieName + "=" + encrypted))
            Equal(HttpStatusCode.Unauthorized, response.StatusCode);

        clock.Now = issued.AddHours(1).AddSeconds(1);
        using HttpResponseMessage expired = await host.SendAsync(client, cookie: CookieName + "=" + encrypted);
        Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
    }

    private static async Task CheckKeyedCookiesAsync()
    {
        string[] fixture = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "http-cookies.txt"))
            .Last().Split(' ');
        DateTimeOffset issued = DateTimeOffset.FromUnixTimeSeconds(long.Parse(fixture[0]));
        var clock = new TestClock(issued.AddMinutes(1));
        var sessions = new KerberosCookieSessions(CookieName, new KerberosCookieOptions
        {
            TimeProvider = clock, MaxAge = TimeSpan.FromHours(2)
        }, FixtureSigningKey, FixtureEncryptionKey);
        var service = new KerberosService(ServiceKeytab(), new() { TimeProvider = clock });
        const string firstKey = "app/cart";
        const string secondKey = "app/雪";
        byte[] cart = [0, 128, 255];
        using var listener = new HttpListener();
        Uri address = StartLoopbackListener(listener);
        using var http = new HttpClient(new HttpClientHandler { UseCookies = false });
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        CancellationToken token = deadline.Token;

        string cookie = CookieName + "=" + fixture[2];
        using (HttpResponseMessage response = await ExchangeAsync(cookie, async context =>
        {
            context.Response.AppendHeader("Set-Cookie", "unrelated=value; Path=/");
            Equal(null, await sessions.GetAsync(context.Request, firstKey, token));
            await sessions.SetAsync(context, firstKey, cart, token);
            cart[1] = 0;
            await sessions.SetAsync(context, secondKey, ReadOnlyMemory<byte>.Empty, token);
            await ExpectFailureAsync<FormatException>(() => sessions.SetAsync(context, firstKey, new byte[4096], token).AsTask());
        }))
        {
            string[] headers = response.Headers.GetValues("Set-Cookie").ToArray();
            Equal(2, headers.Length);
            Equal(true, headers.Contains("unrelated=value; Path=/"));
            string issuedCookie = headers.Single(header => header.StartsWith(CookieName + "=", StringComparison.Ordinal));
            Equal(true, issuedCookie.EndsWith("; HttpOnly; Secure; SameSite=Lax", StringComparison.Ordinal));
            cookie = issuedCookie.Split(';')[0];
        }

        using (HttpResponseMessage response = await ExchangeAsync(cookie, async context =>
        {
            byte[] firstRead = (await sessions.GetAsync(context.Request, firstKey, token))!;
            Equal("0080FF", Convert.ToHexString(firstRead));
            firstRead[0] = 255;
            Equal("0080FF", Convert.ToHexString((await sessions.GetAsync(context.Request, firstKey, token))!));
            Equal(0, (await sessions.GetAsync(context.Request, secondKey, token))!.Length);
            Equal(null, await sessions.GetAsync(context.Request, "APP/cart", token));
            using var canceled = new CancellationTokenSource();
            canceled.Cancel();
            await ExpectFailureAsync<OperationCanceledException>(() => sessions.GetAsync(context.Request, firstKey, canceled.Token).AsTask());
            await ExpectFailureAsync<OperationCanceledException>(() => sessions.SetAsync(context, firstKey, cart, canceled.Token).AsTask());
            KerberosIdentity? identity = await sessions.FindAsync(context.Request, token);
            Equal("http-fixture", identity?.Username);
            Equal(fixture[1], identity?.Credentials?.SessionIdText);
            await sessions.SetAsync(context, firstKey, new byte[] { 42 }, token);
        }))
            cookie = response.Headers.GetValues("Set-Cookie").Single().Split(';')[0];

        using HttpResponseMessage noCookie = await ExchangeAsync(null, async context =>
        {
            Equal(null, await sessions.GetAsync(context.Request, firstKey, token));
            Equal(null, await sessions.GetAsync(context.Request, KerberosHttp.IdentitySessionKey, token));
            await sessions.SetAsync(context, firstKey, cart, token);
        });
        string appCookie = noCookie.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
        using HttpResponseMessage appOnly = await ExchangeAsync(appCookie, async context =>
        {
            Equal("0000FF", Convert.ToHexString((await sessions.GetAsync(context.Request, firstKey, token))!));
            await CheckUnauthenticatedAsync(context);
        });
        Equal(HttpStatusCode.Unauthorized, appOnly.StatusCode);
        Equal("Negotiate", appOnly.Headers.WwwAuthenticate.Single().ToString());

        clock.Now = issued.AddHours(1).AddSeconds(1);
        using HttpResponseMessage expiredIdentity = await ExchangeAsync(cookie, async context =>
        {
            Equal("2A", Convert.ToHexString((await sessions.GetAsync(context.Request, firstKey, token))!));
            Equal(0, (await sessions.GetAsync(context.Request, secondKey, token))!.Length);
            Equal(null, await sessions.FindAsync(context.Request, token));
            await CheckUnauthenticatedAsync(context);
        });
        Equal(HttpStatusCode.Unauthorized, expiredIdentity.StatusCode);

        int valueStart = CookieName.Length + 1;
        string tampered = cookie[..valueStart] + (cookie[valueStart] == 'A' ? "B" : "A") + cookie[(valueStart + 1)..];
        await CheckInvalidCookieAsync(tampered);
        clock.Now = issued.AddHours(3);
        await CheckInvalidCookieAsync(cookie);

        Task CheckUnauthenticatedAsync(HttpListenerContext context)
            => KerberosHttp.AuthenticateAsync(context, service,
                static (_, _, _) => throw new InvalidOperationException("Expected an unauthenticated session."),
                sessions, cancellationToken: token);

        async Task CheckInvalidCookieAsync(string invalid)
        {
            using HttpResponseMessage response = await ExchangeAsync(invalid, async context =>
            {
                await ExpectFailureAsync<FormatException>(() => sessions.GetAsync(context.Request, firstKey, token).AsTask());
                await ExpectFailureAsync<FormatException>(() => sessions.SetAsync(context, firstKey, cart, token).AsTask());
                Equal(null, await sessions.FindAsync(context.Request, token));
            });
            Equal(false, response.Headers.Contains("Set-Cookie"));
        }

        async Task<HttpResponseMessage> ExchangeAsync(string? requestCookie, Func<HttpListenerContext, Task> exchange)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, address);
            if (requestCookie is not null)
                request.Headers.Add("Cookie", requestCookie);
            Task<HttpResponseMessage> send = http.SendAsync(request, token);
            HttpListenerContext context = await listener.GetContextAsync().WaitAsync(token);
            using (context.Response)
                await exchange(context);
            return await send;
        }
    }

    private static async Task CheckKeyedAuthenticationAsync(CredentialCache cache)
    {
        var clock = new TestClock(CachedTicketTime);
        using var kerberos = KerberosClient.FromCredentialCache(cache, new(), new() { TimeProvider = clock, AutoRenewTickets = false });
        var service = new KerberosService(ServiceKeytab(), new() { TimeProvider = clock, RequireValidPac = false });
        var sessions = new KeyedSessionStore { FailRead = true };
        using var host = new LoopbackServer(service, sessions);
        using var http = new HttpClient();
        using var client = new KerberosHttpClient(kerberos, CachedService, http);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using (HttpResponseMessage accepted = await client.GetAsync(host.Address, deadline.Token))
        {
            Equal(HttpStatusCode.OK, accepted.StatusCode);
            Equal(Completed, accepted.Headers.WwwAuthenticate.Single().ToString());
            Equal("testuser1", (await accepted.Content.ReadAsStringAsync()).Split('|')[0]);
        }
        sessions.FailRead = false;
        using (HttpResponseMessage cached = await client.GetAsync(host.Address, deadline.Token))
        {
            Equal(HttpStatusCode.OK, cached.StatusCode);
            Equal(false, cached.Headers.Contains(KerberosHttp.AuthenticateHeader));
        }
        KerberosCredentials credentials = KerberosCredentials.DecodeGoGob(sessions.Value!);
        Equal(true, credentials.Authenticated);
        Equal("testuser1", credentials.Username);

        clock.Now = credentials.ValidUntil;
        using (HttpResponseMessage expired = await host.SendAsync(http))
            Equal(HttpStatusCode.Unauthorized, expired.StatusCode);

        clock.Now = CachedTicketTime.AddMilliseconds(1);
        sessions.Value = [255];
        sessions.FailWrite = true;
        using HttpResponseMessage failure = await client.GetAsync(host.Address, deadline.Token);
        Equal(HttpStatusCode.InternalServerError, failure.StatusCode);
        Equal("Internal Server Error\n", await failure.Content.ReadAsStringAsync());
        Equal(false, failure.Headers.Contains(KerberosHttp.AuthenticateHeader));
    }

    private static async Task CheckRepeatedChallengeAsync(CredentialCache cache)
    {
        var clock = new TestClock(CachedTicketTime);
        var log = new List<string>();
        using var kerberos = KerberosClient.FromCredentialCache(cache, new(),
            new() { TimeProvider = clock, AutoRenewTickets = false, Logger = log.Add });
        using var transport = new RepeatedChallengeTransport();
        using var http = new HttpClient(transport);
        using var client = new KerberosHttpClient(kerberos, CachedService, http);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using HttpResponseMessage response = await client.GetAsync(new Uri("http://one.example/"), deadline.Token);
        Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Equal("Negotiate", response.Headers.WwwAuthenticate.Single().ToString());
        Equal(2, transport.RequestCount);
        Equal($"using SPN {CachedService}\n", log[0]);
        Equal($"ticket received from cache for {CachedService}\n", log[1]);
    }

    private static async Task ExpectFailureAsync<T>(Func<Task> operation) where T : Exception
    {
        try { await operation(); }
        catch (T) { return; }
        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }

    private static async Task CheckChallengeAsync(string? authorization, string expected)
    {
        using var host = new LoopbackServer(new KerberosService(ServiceKeytab()));
        using var client = new HttpClient();
        using HttpResponseMessage response = await host.SendAsync(client, authorization);
        Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Equal(expected, response.Headers.WwwAuthenticate.Single().ToString());
        Equal("Unauthorised.\n\n", await response.Content.ReadAsStringAsync());
        Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
    }

    private static async Task CheckRedirectsAsync()
    {
        using var kerberos = KerberosClient.WithPassword("unused", "SMB.TEST", string.Empty, new());
        using var transport = new RedirectTransport();
        using var http = new HttpClient(transport);
        using var client = new KerberosHttpClient(kerberos, http: http);
        Uri uri = new("http://one.example/upload");
        using var request = new HttpRequestMessage(HttpMethod.Post, uri) { Content = new StringContent("sample upload") };
        request.Headers.Authorization = new AuthenticationHeaderValue("Negotiate", "ignored");
        request.Headers.Add("Cookie", "example=first-origin");
        request.Options.Set(new HttpRequestOptionsKey<int>("correlation"), 42);
        using HttpResponseMessage response = await client.SendAsync(request);
        Equal(HttpStatusCode.OK, response.StatusCode);
        Equal(3, transport.Count);

        using var local = new HttpRequestMessage(HttpMethod.Post, new Uri(uri, "/local-rewrite"))
        {
            Content = new StringContent("sample upload")
        };
        local.Headers.Authorization = new("Negotiate", "ignored");
        local.Headers.ProxyAuthorization = new("Basic", "ignored");
        local.Headers.Host = "custom.example";
        local.Headers.Add("Cookie", "example=first-origin");
        using HttpResponseMessage rewritten = await client.SendAsync(local);
        Equal(HttpStatusCode.OK, rewritten.StatusCode);
        Equal(6, transport.Count);

        using HttpResponseMessage failure = await client.GetAsync(new Uri(uri, "/rejected"));
        Equal(HttpStatusCode.Unauthorized, failure.StatusCode);
        Equal(Rejected, failure.Headers.WwwAuthenticate.Single().ToString());

        using var fixedService = new KerberosHttpClient(kerberos, "HTTP/one.example", http);
        using HttpResponseMessage otherOrigin = await fixedService.GetAsync(new Uri(uri, "/cross-origin"));
        Equal(HttpStatusCode.Unauthorized, otherOrigin.StatusCode);
        Equal("Negotiate", otherOrigin.Headers.WwwAuthenticate.Single().ToString());

        using var retargeted = new KerberosHttpClient(kerberos, http: http)
        {
            CheckRedirect = (next, redirectResponse) =>
            {
                Equal("/local-rewrite", redirectResponse.RequestMessage!.RequestUri!.AbsolutePath);
                Equal("/local-target", next.RequestUri!.AbsolutePath);
                Equal(null, next.Content);
                next.RequestUri = new("http://two.example/other-target");
                return true;
            }
        };
        using var post = new HttpRequestMessage(HttpMethod.Post, new Uri(uri, "/local-rewrite"))
            { Content = new StringContent("sample upload") };
        post.Headers.Add("Cookie", "example=first-origin");
        using var moved = await retargeted.SendAsync(post);
        Equal(HttpStatusCode.OK, moved.StatusCode);
    }

    private static async Task CheckRedirectLifetimeAsync()
    {
        var address = new Uri("http://one.example/");
        var redirect = new Uri(address, "redirect");
        using var kerberos = KerberosClient.WithPassword("unused", "SMB.TEST", string.Empty, new());
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        CancellationToken token = deadline.Token;

        using var transport = new RedirectBudgetTransport();
        using var http = new HttpClient(transport);
        using (var client = new KerberosHttpClient(kerberos, http: http))
        {
            for (int i = 0; i < 9; i++)
                Equal(true, await FollowsRedirectAsync(client, redirect, token));
            Equal(false, await FollowsRedirectAsync(client, redirect, token));
            Equal(false, await FollowsRedirectAsync(client, redirect, token));
            using HttpResponseMessage direct = await client.GetAsync(address, token);
            Equal(HttpStatusCode.OK, direct.StatusCode);
            Equal(21, transport.RequestCount);
        }

        using (var client = new KerberosHttpClient(kerberos, http: http))
        {
            Equal(false, await FollowsRedirectAsync(client, new Uri(address, "loop"), token));
            Equal(31, transport.RequestCount);
        }

        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var concurrentTransport = new RedirectBudgetTransport(release.Task);
        using var concurrentHttp = new HttpClient(concurrentTransport);
        using var sharedClient = new KerberosHttpClient(kerberos, http: concurrentHttp);
        Task<bool>[] sends = Enumerable.Range(0, 24)
            .Select(_ => FollowsRedirectAsync(sharedClient, redirect, token)).ToArray();
        Equal(24, concurrentTransport.RequestCount);

        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
        Task<bool> canceled = FollowsRedirectAsync(sharedClient, redirect, cancellation.Token);
        cancellation.Cancel();
        try
        {
            await canceled;
            throw new InvalidOperationException("Expected the pending redirect request to be canceled.");
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested && !token.IsCancellationRequested)
        {
        }

        release.SetResult();
        bool[] followed = await Task.WhenAll(sends);
        Equal(9, followed.Count(success => success));
        Equal(34, concurrentTransport.RequestCount);
    }

    private static async Task CheckRedirectReplayAsync()
    {
        using var kerberos = KerberosClient.WithPassword("unused", "SMB.TEST", string.Empty, new());
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false });
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        CancellationToken token = deadline.Token;
        string[] fixtures = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Reference", "http-redirects.txt"));
        foreach (string fixture in fixtures)
        {
            string[] fields = fixture.Split('\t');
            var statuses = fields[2].Split(',').Select(int.Parse).ToArray();
            using var listener = new HttpListener();
            Uri address = new(StartLoopbackListener(listener), "0");
            using var client = new KerberosHttpClient(kerberos, http: http);
            using var taggedRequest = new HttpRequestMessage(HttpMethod.Post, address);
            Task<HttpResponseMessage> send = (fields[0], fields[1]) switch
            {
                ("GET", "-") => client.GetAsync(address, token),
                ("HEAD", "-") => client.HeadAsync(address, token),
                ("POST", "text") => client.PostAsync(address, new StringContent("sample upload", null, new MediaTypeHeaderValue("text/plain")), token),
                ("POST", "tagged") => SendTaggedAsync(client, taggedRequest, token),
                _ => throw new InvalidOperationException($"Unexpected redirect fixture {fixture}.")
            };

            var actual = new List<string>();
            for (int hop = 0; hop <= statuses.Length; hop++)
            {
                Task<HttpListenerContext> receive = listener.GetContextAsync();
                if (await Task.WhenAny(receive, send).WaitAsync(token) == send)
                {
                    listener.Close();
                    try { await receive; }
                    catch (Exception exception) when (exception is HttpListenerException or ObjectDisposedException) { }
                    break;
                }
                HttpListenerContext context = await receive;
                using HttpListenerResponse response = context.Response;
                using var body = new MemoryStream();
                await context.Request.InputStream.CopyToAsync(body, token);
                Equal($"/{hop}", context.Request.Url!.AbsolutePath);
                Equal(null, context.Request.Headers["Authorization"]);
                actual.Add(string.Join('|', context.Request.HttpMethod, RedirectField(Convert.ToHexString(body.ToArray())),
                    RedirectField(context.Request.Headers["Content-Type"]), RedirectField(context.Request.Headers["Content-Language"]),
                    RedirectField(context.Request.Headers["Content-Disposition"]), RedirectField(context.Request.Headers["Content-Length"]),
                    RedirectField(context.Request.Headers["Transfer-Encoding"])));
                response.StatusCode = hop < statuses.Length ? statuses[hop] : (int)HttpStatusCode.OK;
                if (hop < statuses.Length)
                    response.RedirectLocation = (hop + 1).ToString(System.Globalization.CultureInfo.InvariantCulture);
            }

            using HttpResponseMessage result = await send;
            Equal(fixture, string.Join('\t', fields[0], fields[1], fields[2], (int)result.StatusCode, string.Join('\t', actual)));
        }
    }

    private static Task<HttpResponseMessage> SendTaggedAsync(KerberosHttpClient client, HttpRequestMessage request, CancellationToken token)
    {
        request.Content = new StringContent("sample upload", null, new MediaTypeHeaderValue("text/plain"));
        request.Content.Headers.ContentLanguage.Add("en");
        request.Content.Headers.ContentDisposition = new("inline");
        return client.SendAsync(request, token);
    }

    private static string RedirectField(string? value) => string.IsNullOrEmpty(value) ? "-" : value;

    private static async Task<bool> FollowsRedirectAsync(KerberosHttpClient client, Uri uri, CancellationToken token)
    {
        try
        {
            using HttpResponseMessage response = await client.GetAsync(uri, token);
            Equal(HttpStatusCode.OK, response.StatusCode);
            return true;
        }
        catch (HttpRequestException ex) when (ex.Message == "Stopped after 10 HTTP redirects.")
        {
            return false;
        }
    }

    private static async Task CheckPostFormAsync()
    {
        using var kerberos = KerberosClient.WithPassword("unused", "SMB.TEST", string.Empty, new());
        using var client = new KerberosHttpClient(kerberos);
        using var listener = new HttpListener();
        Uri address = StartLoopbackListener(listener);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        string[] fixtures = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Reference", "http-post-form.txt"));
        foreach (string fixture in fixtures)
        {
            string[] expected = fixture.Split('\t');
            KeyValuePair<string, string>[] fields = expected[0] switch
            {
                "mixed" =>
                [
                    new("z", "first value"),
                    new("\U0001F600", "supplementary"),
                    new("a", ""),
                    new("", "empty key"),
                    new("z", "second+value"),
                    new("é", "雪😀"),
                    new("a +&=%?/~*!'()\t", " +&=%?/~*!'()\r\n\0"),
                    new("\uE000", "BMP"),
                    new("", ""),
                    new("z", "third%value"),
                    new("a", "after empty"),
                ],
                "empty" => [],
                _ => throw new InvalidOperationException($"Unexpected form fixture {expected[0]}.")
            };

            Task<HttpResponseMessage> send = client.PostFormAsync(address, fields, deadline.Token);
            HttpListenerContext context = await listener.GetContextAsync().WaitAsync(deadline.Token);
            using var body = new MemoryStream();
            using (HttpListenerResponse response = context.Response)
            {
                await context.Request.InputStream.CopyToAsync(body, deadline.Token);
                response.StatusCode = (int)HttpStatusCode.OK;
            }

            using HttpResponseMessage result = await send;
            Equal(HttpStatusCode.OK, result.StatusCode);
            Equal("POST", context.Request.HttpMethod);
            Equal(null, context.Request.Headers[KerberosHttp.AuthorizationHeader]);
            Equal(expected[1], context.Request.Headers.GetValues("Content-Type")!.Single());
            Equal(expected[2] == "-" ? "" : expected[2], Convert.ToHexString(body.ToArray()));
        }
    }

    public static async Task RunLiveAsync(KerberosClient kerberos, KerberosService service, Keytab keytab, string spn, string username)
    {
        var options = new KerberosCookieOptions { Secure = false };
        var sessions = new KerberosCookieSessions(CookieName, options, FixtureSigningKey, FixtureEncryptionKey);
        using var host = new LoopbackServer(service, sessions);
        using var client = new KerberosHttpClient(kerberos, spn);
        using HttpResponseMessage authenticated = await client.GetAsync(host.Address);
        Equal(HttpStatusCode.OK, authenticated.StatusCode);
        Equal(Completed, authenticated.Headers.WwwAuthenticate.Single().ToString());
        string initial = await authenticated.Content.ReadAsStringAsync();
        Equal(username, initial.Split('|')[0]);
        string header = authenticated.Headers.GetValues("Set-Cookie").Single();
        Equal(true, header.Contains("; Max-Age=2592000; HttpOnly; SameSite=Lax", StringComparison.Ordinal));
        string cookie = header.Split(';')[0][(CookieName.Length + 1)..];
        if (Environment.GetEnvironmentVariable("KERBEROS_TEST_HTTP_COOKIE_OUTPUT") is { } path)
            File.WriteAllText(path, cookie + "\n");

        using HttpResponseMessage cached = await client.GetAsync(host.Address);
        Equal(HttpStatusCode.OK, cached.StatusCode);
        Equal(false, cached.Headers.Contains(KerberosHttp.AuthenticateHeader));
        Equal(false, cached.Headers.Contains("Set-Cookie"));
        Equal(initial, await cached.Content.ReadAsStringAsync());
        using HttpResponseMessage upload = await client.PostAsync(host.Address, new StringContent("sample upload"));
        Equal("sample upload", await upload.Content.ReadAsStringAsync());
        using HttpResponseMessage head = await client.HeadAsync(host.Address);
        Equal(HttpStatusCode.OK, head.StatusCode);

        using var fresh = new KerberosHttpClient(kerberos, spn);
        using HttpResponseMessage post = await fresh.PostFormAsync(host.Address, [new("form field", "upload value")]);
        Equal(HttpStatusCode.OK, post.StatusCode);
        Equal(Completed, post.Headers.WwwAuthenticate.Single().ToString());
        Equal("form+field=upload+value", await post.Content.ReadAsStringAsync());

        using var rawClient = new HttpClient(new HttpClientHandler { UseCookies = false }) { Timeout = TimeSpan.FromSeconds(10) };
        await CheckLiveReplayAsync(kerberos, service, spn, rawClient);
        await CheckMultipartUploadAsync(kerberos, host.Address, spn);
        await CheckInferredHeadersAsync(kerberos, service, keytab, username);

        using var failingHost = new LoopbackServer(service, new KerberosCookieSessions(CookieName,
            options with { MaxLength = 128 }, FixtureSigningKey));
        using var failingRequest = new HttpRequestMessage(HttpMethod.Get, failingHost.Address);
        await KerberosHttp.SetAuthorizationAsync(failingRequest, kerberos, spn);
        using HttpResponseMessage failure = await rawClient.SendAsync(failingRequest);
        Equal(HttpStatusCode.InternalServerError, failure.StatusCode);
        Equal("Internal Server Error\n", await failure.Content.ReadAsStringAsync());
    }

    private static async Task CheckLiveReplayAsync(KerberosClient kerberos, KerberosService service, string spn, HttpClient http)
    {
        using var host = new LoopbackServer(service, workers: 4);
        using var request = new HttpRequestMessage(HttpMethod.Get, host.Address);
        using (HttpResponseMessage missing = await http.SendAsync(request))
        {
            Equal(HttpStatusCode.Unauthorized, missing.StatusCode);
            Equal("Negotiate", missing.Headers.WwwAuthenticate.Single().ToString());
        }

        using var manualRequest = new HttpRequestMessage(HttpMethod.Get, host.Address);
        await KerberosHttp.SetAuthorizationAsync(manualRequest, kerberos, spn);
        string wrapped = manualRequest.Headers.Authorization!.ToString();
        string raw = await CreateHeaderAsync(wrapSpnego: false);
        await CheckAsync(wrapped, HttpStatusCode.OK);
        await CheckAsync(wrapped, HttpStatusCode.Unauthorized);
        await CheckAsync(raw, HttpStatusCode.OK);
        await CheckAsync(wrapped, HttpStatusCode.Unauthorized);
        await CheckAsync(raw, HttpStatusCode.Unauthorized);

        string first = await CreateHeaderAsync(wrapSpnego: true);
        string second = await CreateHeaderAsync(wrapSpnego: true);
        await Task.WhenAll(CheckAsync(first, HttpStatusCode.OK), CheckAsync(second, HttpStatusCode.OK));
        await Task.WhenAll(Enumerable.Range(0, 20).Select(index =>
            CheckAsync(index % 2 == 0 ? first : second, HttpStatusCode.Unauthorized)));

        async Task CheckAsync(string authorization, HttpStatusCode expected)
        {
            using HttpResponseMessage response = await host.SendAsync(http, authorization);
            Equal(expected, response.StatusCode);
            Equal(expected == HttpStatusCode.OK ? Completed : Rejected, response.Headers.WwwAuthenticate.Single().ToString());
        }

        async Task<string> CreateHeaderAsync(bool wrapSpnego)
        {
            KerberosClientContext context = await kerberos.CreateSpnegoTokenAsync(spn, wrapSpnego: wrapSpnego);
            CryptographicOperations.ZeroMemory(context.SessionKey.Value);
            return "Negotiate " + Convert.ToBase64String(context.Token);
        }
    }

    private static async Task CheckMultipartUploadAsync(KerberosClient kerberos, Uri address, string spn)
    {
        byte[] file = new byte[10240];
        new Random(42).NextBytes(file);
        using var multipart = new MultipartFormDataContent("gokrb5-upload-fixture");
        var content = new ByteArrayContent(file);
        content.Headers.ContentType = new("application/octet-stream");
        multipart.Add(content, "file", "fixture.bin");
        byte[] expected = await multipart.ReadAsByteArrayAsync();

        using var client = new KerberosHttpClient(kerberos, spn);
        using HttpResponseMessage response = await client.PostAsync(address, multipart);
        Equal(HttpStatusCode.OK, response.StatusCode);
        Equal(Completed, response.Headers.WwwAuthenticate.Single().ToString());
        Equal(multipart.Headers.ContentType!.ToString(), response.Content.Headers.ContentType!.ToString());
        if (!(await response.Content.ReadAsByteArrayAsync()).AsSpan().SequenceEqual(expected))
            throw new InvalidOperationException("Authenticated multipart upload changed the encoded file body.");
    }

    private static async Task CheckInferredHeadersAsync(KerberosClient kerberos, KerberosService service, Keytab keytab, string username)
    {
        string[] hosts = ["host.test.gokrb5", "cname.test.gokrb5"];
        string[] availableHosts = hosts.Where(host => keytab.Entries.Any(entry => entry.Realm == kerberos.Realm &&
            entry.Principal.ToString() == "HTTP/" + host)).ToArray();
        if (availableHosts.Length == 0)
            return;

        using var server = new LoopbackServer(service);
        using var http = new HttpClient(new LoopbackTransport(server.Address)) { Timeout = TimeSpan.FromSeconds(10) };
        using var client = new KerberosHttpClient(kerberos, http: http);
        foreach (string host in availableHosts)
        {
            Uri origin = new UriBuilder(server.Address) { Host = host }.Uri;
            var protectedPath = new Uri(origin, "modkerb/index.html");
            using (HttpResponseMessage anonymous = await http.GetAsync(protectedPath))
                Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
            using var manualRequest = new HttpRequestMessage(HttpMethod.Get, protectedPath);
            await KerberosHttp.SetAuthorizationAsync(manualRequest, kerberos);
            using (HttpResponseMessage manual = await http.SendAsync(manualRequest))
                await CheckIdentityAsync(manual);

            foreach (string path in new[] { "modgssapi", "redirect" })
            {
                using HttpResponseMessage automatic = await client.GetAsync(new Uri(origin, path));
                await CheckIdentityAsync(automatic);
            }
        }

        async Task CheckIdentityAsync(HttpResponseMessage response)
        {
            Equal(HttpStatusCode.OK, response.StatusCode);
            Equal(Completed, response.Headers.WwwAuthenticate.Single().ToString());
            Equal(username, (await response.Content.ReadAsStringAsync()).Split('|')[0]);
        }
    }

    private static Keytab ServiceKeytab()
        => Keytab.Decode(Convert.FromHexString(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Reference", "service-keytab.hex")).Trim()));

    private static Uri StartLoopbackListener(HttpListener listener)
    {
        using var reservation = new TcpListener(IPAddress.Loopback, 0);
        reservation.Start();
        Uri address = new($"http://127.0.0.1:{((IPEndPoint)reservation.LocalEndpoint).Port}/");
        reservation.Stop();
        listener.Prefixes.Add(address.AbsoluteUri);
        listener.Start();
        return address;
    }

    private static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"HTTP interoperability expected {expected}, received {actual}.");
    }

    private sealed class TestClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class KeyedSessionStore : IKerberosHttpSessionStore
    {
        public byte[]? Value { get; set; }
        public bool FailRead { get; set; }
        public bool FailWrite { get; set; }

        public ValueTask<byte[]?> GetAsync(HttpListenerRequest request, string key, CancellationToken cancellationToken)
        {
            Equal("github.com/jcmturner/gokrb5/v8/sessionCredentials", key);
            if (FailRead)
                throw new IOException("Fixture session read failure.");
            return ValueTask.FromResult(Value?.ToArray());
        }

        public ValueTask SetAsync(HttpListenerContext context, string key, ReadOnlyMemory<byte> value,
            CancellationToken cancellationToken)
        {
            Equal("github.com/jcmturner/gokrb5/v8/sessionCredentials", key);
            if (FailWrite)
                throw new IOException("Fixture session write failure.");
            Value = value.ToArray();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class RepeatedChallengeTransport : HttpMessageHandler
    {
        public int RequestCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            RequestCount++;
            if (RequestCount == 1)
                Equal(null, request.Headers.Authorization);
            else
            {
                Equal(2, RequestCount);
                Equal("Negotiate", request.Headers.Authorization?.Scheme);
                Equal(true, request.Headers.Authorization?.Parameter?.Length > 0);
            }
            var response = new HttpResponseMessage(HttpStatusCode.Unauthorized);
            response.Headers.WwwAuthenticate.ParseAdd("Negotiate");
            return Task.FromResult(response);
        }
    }

    private sealed class LoopbackServer : IDisposable
    {
        private readonly HttpListener listener = new();
        private readonly KerberosService service;
        private readonly IKerberosHttpSessions? sessions;
        private readonly Task server;

        public LoopbackServer(KerberosService service, IKerberosHttpSessions? sessions = null, int workers = 1)
        {
            this.service = service;
            this.sessions = sessions;
            Address = StartLoopbackListener(listener);
            server = Task.WhenAll(Enumerable.Range(0, workers).Select(_ => RunAsync()));
        }

        public Uri Address { get; }

        public async Task<HttpResponseMessage> SendAsync(HttpClient client, string? authorization = null, string? cookie = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, Address);
            if (authorization is not null)
                request.Headers.TryAddWithoutValidation("Authorization", authorization);
            if (cookie is not null)
                request.Headers.Add("Cookie", cookie);
            return await client.SendAsync(request);
        }

        private async Task RunAsync()
        {
            while (listener.IsListening)
            {
                HttpListenerContext context;
                try { context = await listener.GetContextAsync(); }
                catch (Exception exception) when (exception is HttpListenerException or ObjectDisposedException) { return; }
                using HttpListenerResponse response = context.Response;
                if (context.Request.Url?.AbsolutePath == "/redirect")
                {
                    response.Redirect("/modkerb/index.html");
                    continue;
                }
                await KerberosHttp.AuthenticateAsync(context, service, WriteIdentityAsync, sessions);
            }
        }

        private static async Task WriteIdentityAsync(HttpListenerContext context, KerberosIdentity identity, CancellationToken token)
        {
            if (context.Request.HttpMethod == "HEAD")
                return;
            if (context.Request.HttpMethod == "POST")
            {
                context.Response.ContentType = context.Request.ContentType;
                await context.Request.InputStream.CopyToAsync(context.Response.OutputStream, token);
                return;
            }
            if (context.Request.Url?.AbsolutePath == "/modgssapi")
            {
                context.Response.Redirect("/modkerb/index.html");
                return;
            }
            KerberosCredentials? credentials = identity.Credentials;
            string fields = $"{identity.Username}|{identity.SessionId}|{credentials?.DisplayName}|" +
                $"{credentials?.GetActiveDirectory()?.UserID}|{identity.Groups.Contains("test-group")}|{identity.Groups.Contains("disabled-group")}";
            byte[] value = Encoding.UTF8.GetBytes(fields);
            context.Response.ContentLength64 = value.Length;
            await context.Response.OutputStream.WriteAsync(value, token);
        }

        public void Dispose()
        {
            listener.Close();
            server.GetAwaiter().GetResult();
        }
    }

    private sealed class LoopbackTransport(Uri address) : DelegatingHandler(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false
    })
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Uri originalUri = request.RequestUri!;
            string? originalHost = request.Headers.Host;
            request.RequestUri = new Uri(address, originalUri.PathAndQuery);
            request.Headers.Host = address.Authority;
            try { return await base.SendAsync(request, token); }
            finally
            {
                request.RequestUri = originalUri;
                request.Headers.Host = originalHost;
            }
        }
    }

    private sealed class RedirectBudgetTransport(Task? release = null) : HttpMessageHandler
    {
        private int requestCount;

        public int RequestCount => Volatile.Read(ref requestCount);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref requestCount);
            Equal(HttpMethod.Get, request.Method);
            string? target = request.RequestUri!.AbsolutePath switch
            {
                "/redirect" => "/",
                "/loop" => "/loop",
                "/" => null,
                _ => throw new InvalidOperationException("Unexpected redirect path.")
            };
            if (target is null)
                return new(HttpStatusCode.OK);
            if (release is not null)
                await release.WaitAsync(cancellationToken);
            return new(HttpStatusCode.Redirect) { Headers = { Location = new Uri(target, UriKind.Relative) } };
        }
    }

    private sealed class RedirectTransport : HttpMessageHandler
    {
        public int Count { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Count++;
            switch (request.RequestUri!.AbsolutePath)
            {
                case "/upload":
                    Equal(HttpMethod.Post, request.Method);
                    return new(HttpStatusCode.TemporaryRedirect) { Headers = { Location = new Uri("http://two.example/retain") } };
                case "/retain":
                    Equal(HttpMethod.Post, request.Method);
                    Equal("sample upload", await request.Content!.ReadAsStringAsync(cancellationToken));
                    Equal(null, request.Headers.Authorization);
                    Equal(false, request.Headers.Contains("Cookie"));
                    Equal(true, request.Options.TryGetValue(new HttpRequestOptionsKey<int>("correlation"), out int correlation));
                    Equal(42, correlation);
                    return new(HttpStatusCode.SeeOther) { Headers = { Location = new Uri("/finish", UriKind.Relative) } };
                case "/finish":
                    Equal(HttpMethod.Get, request.Method);
                    Equal(null, request.Content);
                    return new(HttpStatusCode.OK);
                case "/local-rewrite":
                    return new(HttpStatusCode.SeeOther) { Headers = { Location = new Uri("/local-target", UriKind.Relative) } };
                case "/local-target":
                    Equal(HttpMethod.Get, request.Method);
                    Equal("sample upload", await request.Content!.ReadAsStringAsync(cancellationToken));
                    Equal(null, request.Headers.Authorization);
                    Equal(null, request.Headers.ProxyAuthorization);
                    Equal(null, request.Headers.Host);
                    Equal("example=first-origin", request.Headers.GetValues("Cookie").Single());
                    return new(HttpStatusCode.TemporaryRedirect) { Headers = { Location = new Uri("http://two.example/other-target") } };
                case "/other-target":
                    Equal(HttpMethod.Get, request.Method);
                    Equal(null, request.Content);
                    Equal(false, request.Headers.Contains("Cookie"));
                    return new(HttpStatusCode.OK);
                case "/rejected":
                    var failure = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                    failure.Headers.WwwAuthenticate.ParseAdd(Rejected);
                    return failure;
                case "/cross-origin":
                    return new(HttpStatusCode.Redirect) { Headers = { Location = new Uri("http://two.example/challenge") } };
                case "/challenge":
                    Equal(null, request.Headers.Authorization);
                    var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                    challenge.Headers.WwwAuthenticate.ParseAdd("Negotiate");
                    return challenge;
                default:
                    throw new InvalidOperationException("Unexpected redirect path.");
            }
        }
    }
}
