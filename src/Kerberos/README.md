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

For HTTP, wrap the client with `KerberosHttpClient` to respond to an HTTP Negotiate challenge, or use `KerberosHttp.SetAuthorizationAsync` on an existing request.

For custom KDC requests, start with `CreateAsRequest` or `CreateTgsRequest`, then pass the updated request to `AsExchangeAsync` or `TgsExchangeAsync`. The client adds its authentication data, verifies the reply and returns the final request and the encrypted KDC reply. `GenerateAndExchangeTgsAsync` combines TGS request generation and exchange. `GetCachedTicketAsync` attempts renewal on an expired renewable entry and returns `null` on a miss or after the KDC rejects its renewal request.

Use `client.VerifyAsReply(request, reply)` to validate a received AS reply offline with the client's configured password or keytab. Pass the request as sent, including its preauthentication data. Verification uses the configured clock and leaves the messages and client state untouched.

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
