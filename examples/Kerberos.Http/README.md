# Kerberos HTTP example

Run the server with the keytab for your HTTP service principal. The loopback example uses plain HTTP.

```sh
dotnet run --project examples/Kerberos.Http -- \
  server http://127.0.0.1:9080/ /path/to/service.keytab --insecure-cookie
```

In another terminal, make two requests with the same client cookie jar. Both responses should show the same session ID.

```sh
dotnet run --project examples/Kerberos.Http -- \
  client http://127.0.0.1:9080/ /path/to/krb5.conf alice EXAMPLE.COM \
  /path/to/client.keytab --spn HTTP/web.example.com --twice
```

Use `--show-ad` on the server to display PAC identity and group information from Active Directory. With an Active Directory account keytab, use `--keytab-principal` to select the account principal associated with the HTTP SPN. The client accepts a KDC endpoint override through `--kdc`.

Use `--body-only` on the client to print the response body on stdout. An HTTP error response exits with status 1.

Use `--no-sessions` on the server and `--preemptive` on the client to exercise the standalone SPNEGO handshake. For an HTTPS listener, configure the certificate binding for `HttpListener` and omit `--insecure-cookie`. To keep cookies valid across server launches, set `KERBEROS_HTTP_SIGNING_KEY` and `KERBEROS_HTTP_ENCRYPTION_KEY` to two independent base64-encoded random 32-byte keys.

## Two-user loopback demo

Supply two user keytabs and the service keytab. The demo starts a listener on the supplied loopback URI, sends one preemptively authenticated GET per user, prints each response code and body, and closes the listener. This mode omits address restrictions on requested tickets and enables FAST. Use `--no-fast` for KDCs that require FAST to be disabled.

```sh
dotnet run --project examples/Kerberos.Http -- \
  demo http://127.0.0.1:9080/ /path/to/krb5.conf EXAMPLE.COM \
  /path/to/service.keytab HTTP/web.example.com \
  alice /path/to/alice.keytab bob /path/to/bob.keytab
```

Add `--show-ad --keytab-principal ACCOUNT` to run the Active Directory workflow with an account keytab. It disables FAST, enables sessions, and makes two GETs per user with a separate cookie jar for each. The two responses for a user share a session ID. For a cross-realm service, configure both realms and map the service hostname to its realm in `krb5.conf`. The `--kdc` override applies to the user realm.

## Periodic ticket lookup

The renewal mode requests a service ticket immediately after login and waits five minutes after each attempt by default. It uses the client's ticket cache and automatic TGT renewal. Stop it with Ctrl+C. Use a shorter `--interval` and `--count` for fixture runs. Use `--quiet` to suppress expiration reports on stdout while keeping diagnostics on stderr.

```sh
dotnet run --project examples/Kerberos.Http -- \
  renew /path/to/krb5.conf alice EXAMPLE.COM /path/to/client.keytab \
  HTTP/web.example.com --interval 1s --count 2
```

## Pinned example comparison

The five gokrb5 v8.4.4 commands were built separately with Go 1.22.2. For execution, private copies took fresh keytabs, KDC configuration, and HTTP endpoints from disposable fixtures. The AD run used two Samba 4.19.5 domains with a forest trust. The other runs used MIT Kerberos 1.16.1. [Pinned source](https://github.com/jcmturner/gokrb5/tree/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/examples)

The Go examples embed their keytabs and Kerberos configuration. The standalone Go HTTP pair uses port 9080, and the two Go demos let the OS choose a loopback port. The standalone Go clients accept `TEST_KDC_ADDR` as a KDC host on port 88. The managed commands take keytab paths, a configuration file for clients, and explicit HTTP URIs. With `--kdc` you can set a host and port.

| Pinned command | Managed invocation | Observed workflow |
| --- | --- | --- |
| `example.go` | `demo` | Two GETs to the embedded listener at `/`, each with that user's Negotiate header. Both returned 200 and identified the user and realm. |
| `example-AD.go` | `demo --show-ad --keytab-principal ACCOUNT` | Two GETs per user at `/` across a domain trust. All four returned 200 with PAC identity and group data. Server logs showed one new session and one reuse per user, with distinct sessions for the two users. |
| `httpClient.go` | `client --body-only` | A GET to `/` followed the Negotiate challenge and printed the authenticated response body. Both standalone clients also authenticated to the other implementation's server. |
| `httpServer.go` | `server` | Root and nested paths used the same handler. Anonymous GET, POST, and HEAD returned 401 with `WWW-Authenticate: Negotiate`. GET and POST returned `Unauthorised.\n\n`; HEAD returned an empty body. After negotiation, cookie-only GET, POST, PUT, HEAD, OPTIONS, and DELETE on the nested route returned 200. HEAD omitted the identity body. |
| `longRunningClient.go` | `renew --quiet` | The initial lookup filled the service ticket cache and the next lookup used it. The source waits five minutes from the end of each attempt. A managed run with a 250 ms interval and a delayed initial TGS reply waited a full interval between the two results. |

The managed server formats and HTML-escapes the identity fields and PAC data, and its cookies are signed and encrypted.
