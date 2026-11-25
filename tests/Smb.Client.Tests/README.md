# SMB client fixtures

Run the offline checks with the .NET 10 SDK.

```sh
dotnet run --project tests/Smb.Client.Tests
```

The loopback checks exercise cancellation with one credit, including requests that receive an interim credit grant. They also verify remote handle cleanup after cancellation and the QUERY_INFO and QUERY_DIRECTORY output window with a one-credit balance.

The optional interoperability runner uses a disposable writable share and, when configured, a read-only share. It creates and removes files and directories. Supply credentials for a synthetic local account.

| Variable | Value |
| --- | --- |
| `SMB_CLIENT_HOST`, `SMB_CLIENT_PORT` | Direct TCP endpoint |
| `SMB_CLIENT_USER`, `SMB_CLIENT_PASSWORD`, `SMB_CLIENT_DOMAIN` | Fixture credentials. The domain may be omitted. |
| `SMB_CLIENT_SHARE`, `SMB_CLIENT_READONLY_SHARE` | Writable share and optional read-only share |
| `SMB_CLIENT_DIALECTS` | Comma-separated `Smb202,Smb210,Smb300,Smb302,Smb311` or `Default` |
| `SMB_CLIENT_SIGNING` | Set to `1` to require signing |
| `SMB_CLIENT_ENCRYPTION` | Set to `1` to assert that the fixture requires encryption |
| `SMB_CLIENT_PROFILE` | Optional `samba`, `samba-signing`, `pinned-go`, or `pinned-csharp` |

```sh
dotnet run --project tests/Smb.Client.Tests -- interop
```

The Samba profile adds directory and filesystem metadata, Unicode, globbing, server-side copy, symbolic links, and read-only share checks. The signing profile validates required signing and the reference error for unsigned Samba FLUSH interim responses. The pinned server profiles record the reference `FILE_ALL_INFORMATION` and LOGOFF behavior.

Samba 4.22.10 can create and read reparse data for symbolic links. The Samba profile checks the pinned Go client’s SMB 3.1.1 behavior for two root-level relative links. Samba sends aligned error context data for the odd-length target and unpadded data for the even-length target. The client follows the first link and rejects the second context.

## Pinned Go public API inventory

From this repository root, set `go_checkout` to an unmodified checkout of go-smb2 at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. With Go 1.22 or later, the AST tool prints the root package declarations, including alias targets. Run this Bash command to check the [client API table](../../src/Smb.Client/README.md#reference-api) against the inventory.

```bash
set -o pipefail
inventory=$(go run tests/Smb.Client.Tests/Reference/list-public-api.go "$go_checkout")
diff -u \
    <(printf '%s\n' "$inventory" | cut -f2 | sed 's/ = .*//' | LC_ALL=C sort) \
    <(awk -F '|' '
        /^\| go-smb2 v1.1.0 \|/ { table = 1; next }
        table && !NF { exit }
        table {
            n = split($2, names, "`")
            for (i = 2; i <= n; i += 2) print names[i]
        }
    ' src/Smb.Client/README.md | LC_ALL=C sort)
```

Run the AST tool with `-go115` before the checkout argument to apply the Go 1.15 release tags. The resulting inventory omits `Share.DirFS`.

## Pinned Go packet vectors

The offline runner compares encoded bytes and decoded field values against `Reference/client-packets.tsv`. Regenerate it from a disposable checkout of go-smb2 v1.1.0 at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. Assign the absolute path of this repository to `port_root` before running these commands from the Go checkout.

```sh
mkdir -p cmd/client-vectors
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-client-packets.go" cmd/client-vectors/main.go
GOTOOLCHAIN=go1.26.0 go run ./cmd/client-vectors > "$port_root/tests/Smb.Client.Tests/Reference/client-packets.tsv"
```

The client constant table can be regenerated from the same checkout.

```sh
mkdir -p cmd/client-constants
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-client-constants.go" cmd/client-constants/main.go
GOTOOLCHAIN=go1.26.0 go run ./cmd/client-constants > "$port_root/tests/Smb.Client.Tests/Reference/client-constants.tsv"
GOTOOLCHAIN=go1.26.0 go run ./cmd/client-constants csharp > "$port_root/src/Smb.Client/ClientWireConstants.cs"
```

## Pinned Go whole-file read vectors

`Reference/read-file.tsv` records READ offsets, lengths, and credit charges from `Share.ReadFile` running against a scripted peer. It also records the result and hash of the returned bytes, including partial data on errors. The managed loopback test replays the peer replies and compares both the requests and the API results. Regenerate the vectors from the same checkout with Go 1.26.0 on linux/amd64.

```sh
mkdir -p cmd/read-file-vectors
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-read-file.go" cmd/read-file-vectors/main.go
GOTOOLCHAIN=go1.26.0 go run ./cmd/read-file-vectors > "$port_root/tests/Smb.Client.Tests/Reference/read-file.tsv"
```

## Pinned Go file close

Run the close oracle from a disposable go-smb2 checkout at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. It uses the read fixture's synthetic SMB peer over `net.Pipe`. [Go close oracle](Reference/file-close_test.go)

```sh
mkdir -p cmd/file-close-oracle
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-read-file.go" \
    "$port_root/tests/Smb.Client.Tests/Reference/file-close_test.go" cmd/file-close-oracle/
GOTOOLCHAIN=go1.26.0 go test ./cmd/file-close-oracle -run '^TestFileClose$' -v -count=1
```

| Go operation | Result observed against the scripted peer |
| --- | --- |
| First close | Success after one CLOSE for the open handle. |
| Repeated close, including with a canceled context | `*os.PathError` with `Op` equal to `close`, `Path` equal to `remote.bin`, and `Err` equal to `os.ErrInvalid`. No additional CLOSE. |
| Failed close followed by a retry | `*os.PathError` with `Err` equal to `os.ErrPermission`. The retry sends CLOSE for the same handle and succeeds. |
| Close on an open handle with a canceled context | `*os.PathError` wrapping `*smb2.ContextError` with `Err` equal to `context.Canceled`. No CLOSE. The test disconnects the tree for cleanup. |
| Normal `ReadFile` cleanup | One CLOSE after EOF. |

The managed loopback case covers the explicit close error, concurrent closes and disposal, failure and retry, per-call cancellation, and synchronous and asynchronous disposal. An explicit close on an open handle with a canceled share context returns a path error carrying the original cancellation token and sends no CLOSE. Disposal can then release that handle. Run it with `dotnet run --project tests/Smb.Client.Tests -c Release`. [Managed close test](FileCloseTests.cs)

## Pinned Go context deadlines

Run this oracle from a disposable go-smb2 checkout at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. It runs the synthetic SMB peer over loopback TCP. [Go deadline oracle](Reference/context-deadline_test.go)

```sh
mkdir -p cmd/context-deadline-oracle
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-read-file.go" \
    "$port_root/tests/Smb.Client.Tests/Reference/file-close_test.go" \
    "$port_root/tests/Smb.Client.Tests/Reference/context-deadline_test.go" cmd/context-deadline-oracle/
go test ./cmd/context-deadline-oracle -run '^TestContextDeadline$' -v -count=1 -timeout=20s
```

The Go cases cover deadline expiry and manual cancellation before and during negotiation and a file READ. `errors.Is(contextError.Err, context.DeadlineExceeded)` and `contextError.Timeout()` agree in each case. The managed loopback cases expect the corresponding `SmbContextException.IsTimeout` result and verify the late READ cannot change the caller's buffer. Explicit close reports the share context error, and managed disposal still closes the handle. The offline runner also verifies cancellation ordering, timer disposal, a 60-day deadline and sub-millisecond rounding with a controlled `TimeProvider`. [Managed deadline tests](DeadlineTests.cs)

## Pinned Go file timestamp vectors

`Reference/file-times.tsv` records the pinned client's FILETIME decoding and the FILE_BASIC_INFORMATION payload produced by the conversions used in `Share.Chtimes`. The managed loopback tests exercise path stat and lstat, open-handle stat, directory enumeration, and both timestamp setters. Regenerate the vectors from the same checkout.

```sh
mkdir -p cmd/file-time-vectors
cp "$port_root/tests/Smb.Client.Tests/Reference/generate-file-times.go" cmd/file-time-vectors/main.go
GOTOOLCHAIN=go1.26.0 go run ./cmd/file-time-vectors > "$port_root/tests/Smb.Client.Tests/Reference/file-times.tsv"
```
