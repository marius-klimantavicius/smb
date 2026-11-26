# Host example reference fixtures

## Listener flags and exit status

On Linux, the pinned `localdisk` example and `Smb.Host localdisk` both used the last `-addr` flag and stopped parsing at the first positional argument. Both accepted `--addr=127.0.0.1:` with a disposable share root and exited with status 0 on SIGTERM. An occupied loopback port or an address missing its port caused both disk hosts to exit with status 1. In `mem-backend` mode both implementations reported the listener failure on stderr and exited with status 0. The host suite exercises both addresses and exit codes through the executable. [Process checks](../Logging.cs)

## In-memory backend

Run `dotnet run --project tests/Smb.Host.Tests -c Release` from this repository. To repeat the upstream comparison, copy `memory_backend_test.go` and `memory_enumeration_test.go` into `examples/mem-backend` in a temporary writable checkout of go-smb-server at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. Run the following from that Go checkout.

```sh
GOTOOLCHAIN=go1.26.0 go test -run '^TestMemoryBackend(Port|Timestamp|Enumeration)Oracle$' -count=1 -v ./examples/mem-backend
```

Both runners check UTF-8 wildcard matching and ordering, a write beyond 64 MiB, truncation and zero-filled growth, and a nested rename through two aliases. The managed runner also tests a write at an 8 GiB logical offset using sparse pages and preservation of an unrelated root entry with the same basename.

The in-memory handle returns the available bytes and leaves the rest of the destination untouched. At or beyond the end it returns zero bytes with a nil Go error, exposed as `IsEndOfFile == false` through `IReadResultHandle`. A zero-length buffer gives the same result. On the wire, the managed host returns a successful short READ for available data and `STATUS_END_OF_FILE` for a zero-byte read.

The enumeration tests obtain the sequence before creating files and reuse it after changing the directory. Both check that a paused traversal keeps a consistent view and that a waiting writer can finish after early termination. The managed test also cancels a waiting operation, then resumes and disposes of the enumerator on a worker thread.

On Linux, a separate SMB 3.0.2 loopback run at `8a47a90` used each combination of the Go and managed clients and the two standalone `mem-backend` hosts. To repeat the sequence with the default path normalization, create `dir`, write five bytes to `dir/before` and six to `dir/middle`, open the root, and read one entry. All four pairings returned `dir`. Open `dir`, rename `dir/before` to `dir/after`, then finish the root listing on its original handle. The buffered entries still reported `dir\before` (5) and `dir\middle` (6). A fresh root listing reported `dir`, `dir\after` (5) and `dir\middle` (6). Both memory backends stored the on-wire backslash as part of each root filename. Listings of `dir` were empty through both the held directory handle and a fresh lookup.

All four pairings read back the five original bytes from `dir/after`, reported a missing file for `dir/before`, and left the root empty after explicit removal of the two files and the directory. Both clients unmounted successfully. LOGOFF succeeded on the managed host and returned the known signature error on pinned Go. [Related filesystem comparison](../../Smb.Client.Tests/Reference/named-filesystem-comparison.md)

The timestamp oracle checks that the memory example preserves exact SET_INFO last-write timestamps in all four fields, including out-of-range times, and preserves the existing timestamp for a zero FILETIME. The managed tests run those cases over Direct TCP and check the timestamps returned by QUERY_INFO, CREATE, CLOSE, and QUERY_DIRECTORY.

The Go and managed fixtures also write one byte after setting an exact timestamp, then open the file with the overwrite disposition. WRITE sets a fresh modification time. Overwrite truncates the file to zero bytes and preserves all four timestamps. The managed test checks that a still-open SMB handle observes the same timestamps through QUERY_INFO.

## Custom authentication

Copy `custom_auth_test.go` into `examples/custom-auth` in the same pinned checkout and run the following to check credential parsing and first-match lookup.

```sh
GOTOOLCHAIN=go1.26.0 go test -run '^TestFileCredentialsPortOracle$' -count=1 -v ./examples/custom-auth
```

For the end-to-end check, run the following from the managed repository root with Python 3, Go and the .NET 10 SDK.

```sh
python3 tests/Smb.Client.Tests/Reference/run-client-example.py --custom-auth
```

The runner builds the pinned Go `examples/custom-auth` executable and the managed `Smb.Host custom-auth` mode. The runner copies the accounts from the checksum-verified Go module and adds `WORKGROUP\ıpek` to verify Unicode username handling. Both hosts receive the same temporary `-users` file, a private temporary share directory and an ephemeral IPv4 loopback port. The pinned Go client and packaged managed client each use the default dialect offer and connect once with the JSON password and once with an incorrect password for each account. [Runner](../../Smb.Client.Tests/Reference/run-client-example.py)

On 2026-11-26, managed revision `f1cd3a17995610ec968a8c842256876fc6c1265d` (.NET SDK 10.0.114) and Go server `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` (Go 1.26.0) produced the following results with `WORKGROUP\alice` and `WORKGROUP\bob`.

| Host | Correct passwords (four sessions per host) | Incorrect passwords (four attempts per host) |
| --- | --- | --- |
| Pinned Go | Both clients wrote and read back the exact 12 bytes of `Hello world!`, closed and deleted the file, and disconnected the tree. Both reported `invalid response error: unverified packet returned` at LOGOFF. | All four received `STATUS_LOGON_FAILURE` (`0xc000006d`) at SESSION_SETUP, before TREE_CONNECT. |
| Managed | Both clients completed the same file operations, tree disconnect and LOGOFF. | All four received the same SESSION_SETUP rejection before TREE_CONNECT. |

Every successful SESSION_SETUP response was signed with session flags zero. The runner found the backing directory empty after each of the 16 connections.

## Multiple disk shares

Run `python3 tests/Smb.Client.Tests/Reference/run-client-example.py --multi-share` to compare the pinned Go and managed multi-share examples on loopback. Each client mounts `documents`, `media` and `scratch` on one authenticated SMB 3.0.2 session before starting file I/O. Every share contains a `seed.txt` with different bytes. The client copies its contents to `output.txt` and disconnects that tree while the remaining trees are still mounted. The runner checks both files in each backing directory for all four client/server pairings.
