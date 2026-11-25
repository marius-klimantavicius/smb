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

## Service

```csharp
var service = new KerberosService(Keytab.Load(serviceKeytabPath));
KerberosAcceptance acceptance = service.Accept(receivedToken);
```

The result includes the established principal, the selected session key, and group SIDs from a verified PAC when present. Service instances using the system clock share a replay cache. Set `RequireValidPac = false` to accept a ticket if its presented PAC fails verification. `KerberosHttp.AuthenticateAsync` supports application-owned HTTP sessions or the built-in `KerberosCookieSessions` store. The runnable HTTP example includes the Go-compatible cookie format.

## Compatibility

The supported encryption profiles match the pinned Go module's `GetEtype` cases. AES-128 and AES-256 support both SHA-1 and SHA-2 profiles. Triple DES and RC4-HMAC are available for interoperability with existing deployments. The standalone port has no optional crypto provider or package dependency.

The [port coverage notes](PORT-COVERAGE.md) map Go packages to this assembly and list open compatibility cases. The repository’s Kerberos reference fixtures record provenance and how to run the offline and live tests.
