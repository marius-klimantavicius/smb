# In-memory example reference fixture

Run `dotnet run --project tests/Smb.Host.Tests -c Release` from this repository. To repeat the upstream comparison, copy `memory_backend_test.go` into `examples/mem-backend` in a temporary writable checkout of go-smb-server at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. Run the following from that Go checkout.

```sh
GOTOOLCHAIN=go1.26.0 go test -run '^TestMemoryBackend(Port|Timestamp)Oracle$' -count=1 -v ./examples/mem-backend
```

Both runners check UTF-8 wildcard matching and ordering, a write beyond 64 MiB, truncation and zero-filled growth, and a nested rename through two aliases. The managed runner also tests a write at an 8 GiB logical offset using sparse pages and preservation of an unrelated root entry with the same basename.

The timestamp oracle checks that the memory example preserves exact SET_INFO last-write timestamps in all four fields, including out-of-range times, and preserves the existing timestamp for a zero FILETIME. The managed tests run those cases over Direct TCP and check the timestamps returned by QUERY_INFO, CREATE, CLOSE, and QUERY_DIRECTORY.

Copy `custom_auth_test.go` into `examples/custom-auth` in the same pinned checkout and run the following to check credential parsing and first-match lookup.

```sh
GOTOOLCHAIN=go1.26.0 go test -run '^TestFileCredentialsPortOracle$' -count=1 -v ./examples/custom-auth
```
