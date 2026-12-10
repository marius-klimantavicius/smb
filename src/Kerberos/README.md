# Kerberos

Managed Kerberos 5, GSS-API, and SPNEGO for .NET 10, based on the gokrb5 v8.4.4 module. This library builds and packages independently of SMB and uses the .NET base class library.

## Client

Use a `KerberosConfiguration` loaded from krb5.conf. A client can log in with a password, use a client keytab, or use credentials from an existing MIT FILE cache.

```csharp
using Smb.Kerberos;

KerberosConfiguration config = KerberosConfiguration.Load(configPath);
using var client = KerberosClient.WithKeytab(username, realm, Keytab.Load(clientKeytabPath), config);
await client.AffirmLoginAsync(cancellationToken);

KerberosClientContext context = await client.CreateSpnegoTokenAsync(
    servicePrincipal, cancellationToken: cancellationToken);
```

To share credentials with Linux applications such as SqlClient, set `KRB5CCNAME` before starting the consuming process. For example, use `export KRB5CCNAME="FILE:${XDG_RUNTIME_DIR}/app.krb5cc"` with an existing user-owned runtime directory. Pass the same cache name to the managed client.

```csharp
var options = new KerberosClientOptions { CredentialCachePath = Environment.GetEnvironmentVariable("KRB5CCNAME") };
using var client = KerberosClient.WithKeytab(username, realm, Keytab.Load(clientKeytabPath), config, options);
await client.AffirmLoginAsync(cancellationToken);
```

`CredentialCachePath` accepts a filesystem path or a `FILE:` cache name. The client loads tickets for its principal at construction. `AffirmLoginAsync` reuses a valid TGT or obtains one with the configured credentials. Ticket acquisition, renewal, and explicit eviction update the MIT FILE v4 cache immediately. Files are created with owner-only permissions on Unix and survive client disposal. With the default `null` option, tickets stay in memory.

Native consumers using the same cache can request their own service tickets from the TGT, including `MSSQLSvc/<fqdn>:<port>` for SQL integrated authentication. Managed writers merge changes with the current file and replace it atomically. Schedule simultaneous writes from other Kerberos implementations separately when every update must be retained. [MIT FILE cache format](https://web.mit.edu/kerberos/krb5-latest/doc/formats/ccache_file_format.html) · [Microsoft SQL Server Kerberos authentication](https://learn.microsoft.com/en-us/sql/linux/security/authentication/understand-active-directory)

For HTTP, wrap the client with `KerberosHttpClient` to respond to an HTTP Negotiate challenge, or use `KerberosHttp.SetAuthorizationAsync` on an existing request.

```csharp
using var negotiate = new KerberosHttpClient(client);
negotiate.HttpClient.Timeout = TimeSpan.FromSeconds(15);
negotiate.HttpClient.DefaultRequestHeaders.Accept.ParseAdd("application/json");
using var response = await negotiate.GetAsync(uri, cancellationToken);
```

`KerberosHttpClient.HttpClient` returns the instance used for each HTTP send. A wrapper-created client starts with an unlimited timeout. Set its timeout before the first request and edit default headers when there are no outstanding requests. Pass a cancellation token to the wrapper to set a deadline across redirects and Negotiate retries. The wrapper disposes the HTTP client it creates. If you supply an `HttpClient`, you own it and its handler configuration. Disable automatic redirects on that handler and use a separate cookie jar for each Kerberos identity.

Set `KerberosHttpClient.CheckRedirect` in an object initializer to inspect the proposed request and the redirect response. Return `true` to follow or `false` to receive the original response and its body. The callback runs before the client consumes a redirect allowance. For example, `CheckRedirect = (next, response) => next.RequestUri!.Host == response.RequestMessage!.RequestUri!.Host` follows redirects to the same host. An application exception becomes the inner cause of an `HttpRequestException` carrying the redirect status. Cancellation exceptions propagate directly.

Use `config.GetKdcHostsAsync(realm, tcp)` and `config.GetPasswordHostsAsync(realm, tcp)` to read endpoint strings in preference order. Configured strings keep their host and port spelling, including service names and leading zeros. `GetKdcEndpointsAsync` and `GetPasswordEndpointsAsync` return typed endpoints for network use.

For custom KDC requests, start with `CreateAsRequest` or `CreateTgsRequest`, then pass the updated request to `AsExchangeAsync` or `TgsExchangeAsync`. The client adds its authentication data, verifies the reply and returns the final request and the encrypted KDC reply. `GenerateAndExchangeTgsAsync` combines TGS request generation and exchange. `GetCachedTicketAsync` attempts renewal on an expired renewable entry and returns `null` on a miss or after the KDC rejects its renewal request.

Inspect cached service SPNs and lifetimes, including expired entries, through `client.GetServiceCacheMetadata().Entries`. Call `client.RemoveCachedTicket(spn)` with the issued SPN or `client.ClearCachedTickets()` to evict all service tickets while retaining the TGT sessions. Applications may set `CredentialCache.Path` after loading the cache.

Use `client.DecryptAsReply(request, reply)` to decrypt and validate a received AS reply offline with the client's configured password or keytab. Pass the request as sent, including its preauthentication data. The returned `KdcReplyPart` includes the session key, ticket times, flags, addresses, and encrypted PA-DATA. The caller owns the returned buffers and should clear `part.Key.Value` with `CryptographicOperations.ZeroMemory` after use. Use `client.VerifyAsReply(request, reply)` when you only need validation. Both methods use the configured clock and leave the messages and client state untouched.

## Credential identity

`KerberosCredentials` implements `IKerberosIdentity`, the managed counterpart to `goidentity.Identity` in v6.0.1. `Realm` carries Go's `Domain`, and `SessionIdText` preserves the session identifier verbatim. `IsExpired` uses the system clock by default and accepts a `TimeProvider` for callers that supply their own clock. `AuthorizationAttributes` includes disabled entries. Authorization checks use ordinal names and return `false` for disabled or absent entries.

The managed attribute view exposes read-only `JsonElement` values. Setters serialize or copy values, while Go exposes the mutable map and retains the dynamic value types. `KerberosCredentials.GoAttributes` and `SetGoAttribute` preserve explicit gob types when needed. Nil maps appear as empty views, and adding entries initializes them. The managed authorization name collection is a live view of its backing map. Go returns a fresh slice each time. The managed removal methods return whether an entry existed.

`EncodeGoGob` and `LoadGoGob` map to `Marshal` and `Unmarshal`. Gob carries password and keytab presence flags only. Loading replaces the identity metadata, preserves a password or keytab already attached to the receiver, and leaves the receiver untouched on a decoding error. The managed codec throws exceptions, enforces size and nesting limits, and requires the input to contain exactly one snapshot. `AuthTime` and expiry checks use 100 ns `DateTimeOffset` precision. The decoder requires credential timestamps in the managed range, and gob round trips preserve their original Go precision until a caller assigns a new time.

## Service

```csharp
var service = new KerberosService(Keytab.Load(serviceKeytabPath));
KerberosAcceptance acceptance = service.Accept(receivedToken);
```

The result includes the established principal, the selected session key, and group SIDs from a verified PAC when present. Service instances using the system clock share a replay cache. Set `RequireValidPac = false` to accept a ticket if its presented PAC fails verification. `KerberosHttp.AuthenticateAsync` supports application-owned HTTP sessions or the built-in `KerberosCookieSessions` store. The runnable HTTP example includes the Go-compatible cookie format.

Applications with their own transport can use `SpnegoMechanism` on both ends. The initiator creates a typed context token and the acceptor reports the GSS status and established context.

```csharp
IGssMechanism initiator = new SpnegoMechanism(client, servicePrincipal);
await initiator.AcquireCredentialsAsync();
GssInitiatorContext initiation = await initiator.InitSecurityContextAsync();

var acceptor = new SpnegoMechanism(service);
GssContextResult result = acceptor.AcceptSecurityContext(initiation.Token.Encode());
if (result.IsAuthenticated)
    Console.WriteLine(result.Context!.Username);
```

## Compatibility

The supported encryption profiles match the pinned Go module's `GetEtype` cases. AES-128 and AES-256 support both SHA-1 and SHA-2 profiles. Triple DES and RC4-HMAC are available for interoperability with existing deployments. The standalone port has no optional crypto provider or package dependency.

The [port coverage notes](PORT-COVERAGE.md) map Go packages to this assembly and list open compatibility cases. The repository’s Kerberos reference fixtures record provenance and how to run the offline and live tests.
