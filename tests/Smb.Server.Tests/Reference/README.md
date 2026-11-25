# Server backend error reference fixture

Copy `backend_error_test.go` into `smb/server` in a temporary writable checkout of go-smb-server at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` and run the following from that checkout.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortBackendErrorContinues$' -v ./smb/server
```

The client observes `STATUS_ACCESS_DENIED` for an application-specific open failure, then successfully opens another file on the same connection. The managed server test also checks a backend read timeout, lazy enumeration failure, and custom pipe exception followed by successful operations. The C# pipe callback can throw an exception, while the Go interface returns only the result bytes.
