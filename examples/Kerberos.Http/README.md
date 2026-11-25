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

Use `--no-sessions` on the server and `--preemptive` on the client to exercise the standalone SPNEGO handshake. For an HTTPS listener, configure the certificate binding for `HttpListener` and omit `--insecure-cookie`. To keep cookies valid across server launches, set `KERBEROS_HTTP_SIGNING_KEY` and `KERBEROS_HTTP_ENCRYPTION_KEY` to two independent base64-encoded random 32-byte keys.

Use the renewal mode to keep a client running and request a service ticket every five minutes. Stop it with Ctrl+C. Use a shorter `--interval` and `--count` for fixture runs.

```sh
dotnet run --project examples/Kerberos.Http -- \
  renew /path/to/krb5.conf alice EXAMPLE.COM /path/to/client.keytab \
  HTTP/web.example.com --interval 1s --count 2
```
