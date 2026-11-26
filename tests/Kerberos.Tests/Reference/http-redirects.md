# Kerberos HTTP redirect replay

The fixture records 23 same-origin HTTP/1.1 cases from gokrb5 v8.4.4 at commit `47cd2e7744531465a983bf457bac38e6ad8f4684`, built with Go 1.26.0 on Linux x64. Each case uses a new SPNEGO client and a finite server on IPv4 loopback. The server reads every request body before responding. The POST payload is the 13-byte text `sample upload`. The fixture requires no KDC or credentials. [Go probe](http_redirect_oracle.go) · [Recorded requests](http-redirects.txt) · [Managed comparison](../KerberosHttpTests.cs)

| Flow | Observed result |
| --- | --- |
| GET and HEAD through all five redirect codes and both chains | The method stays the same. Each request has an empty body and no content framing. |
| POST through 301, 302, or 303 | The next request is GET and carries the original 13 bytes using chunked transfer encoding. The captured content type and content language are removed. Content disposition is preserved when present. |
| POST through 307 or 308 | Each hop keeps the method, body, content headers, and 13-byte content length. The same holds for consecutive 307 and 308 responses before a method rewrite. |
| POST through 302 → 307 or 301 → 308 | The client returns the 307 or 308 after the rewritten GET. The server receives no request at the next location. |
| POST through 307 → 308 → 303 → 301 | The first three requests are POST with a content length of 13. The final two requests are GET with the same bytes and chunked framing. |

At managed revision `1b35efe`, the rewritten GET requests had empty bodies and lost content disposition. The client also followed the 307 or 308 after a rewrite and reached HTTP 200. The updated managed test compares each hop and the returned status with the recorded Go results. The origin test also checks that a subsequent cross-origin redirect carries neither the body restored by the rewrite nor the caller's cookie. The existing redirect lifetime test checks the shared nine-hop allowance, concurrent sends, and cancellation.

Go's HTTP client constructs the next request before gokrb5's redirect callback restores the captured reader. Go 1.26.0 copies the body replay callback for 307 and 308, and removes selected content headers and the content length when changing to GET or HEAD. gokrb5 reattaches the reader after that change. Since the rewritten request lacks a replay callback, Go returns a subsequent 307 or 308 to the caller. A control run with Go 1.22.2 retained the MIME headers after a rewrite and returned the second consecutive method-preserving redirect. The checked-in results use Go 1.26.0. [Pinned gokrb5 redirect code](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/spnego/http.go#L82-L121) · [Go 1.26.0 HTTP client](https://github.com/golang/go/blob/go1.26.0/src/net/http/client.go)

Each row lists the starting method, body case, server's planned redirect statuses, and final status returned to the caller. The remaining fields record each request as method, hex body, content type, content language, content disposition, content length, and transfer encoding. A hyphen marks an absent or empty field.

From the SMB repository root, set `gokrb5_v8` to the pinned module directory and use Go 1.26.0 with the module dependencies cached.

```sh
repo="$PWD"
(
  cd "$gokrb5_v8"
  GOPROXY=off GOSUMDB=off go run "$repo/tests/Kerberos.Tests/Reference/http_redirect_oracle.go"
) | diff -u tests/Kerberos.Tests/Reference/http-redirects.txt -
dotnet run --project tests/Kerberos.Tests/Kerberos.Tests.csproj --configuration Release
```

## Application redirect callback

The pinned Go callback received exactly one preceding request on each invocation because gokrb5 starts a new HTTP send for every hop. On POST → 307 it saw the proposed POST with a body. On the following 303 it saw a GET with no body. After the callback allowed that redirect, the final GET sent the original bytes and the header set by the callback. Returning `http.ErrUseLastResponse` preserved the status and readable body. Returning an application error preserved its identity and the redirect status. Neither decision consumed a lifetime redirect slot. [Go callback oracle](http_redirect_callback_oracle.go) · [Loopback package consumer](../../packaging/KerberosConsumer.cs)

The C# callback receives the preceding request through `response.RequestMessage`. Returning `false` corresponds to `http.ErrUseLastResponse`. A thrown application error is available through `HttpRequestException.InnerException`, and `StatusCode` carries the response status. Go can return the closed response alongside that error. .NET attaches content headers to `HttpContent`, so during a rewrite the callback sees a null content object. Redirects still follow the wrapper’s origin and scheme rules if the callback edits the destination.

To replay the callback check, use the same pinned module and Go toolchain as above, substituting `http_redirect_callback_oracle.go` for `http_redirect_oracle.go`. Run `python3 tests/packaging/verify.py` from the repository root to exercise the published C# API.
