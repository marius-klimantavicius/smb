# Local share symbolic link fixtures

Copy `links_test.go` into `smb/vfs` in a temporary writable checkout of go-smb-server at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. From that checkout run the following.

```sh
GOTOOLCHAIN=go1.26.0 go test -count=1 -run '^TestPortInShareLinkMetadata$' -v ./smb/vfs
```

The C# and Go runners verify link metadata, removal below a directory alias, and the original path used by a listing after an alias rename. The C# VFS runner also checks its restricted share policy and Windows junction handling. Windows must grant the process permission to create test symbolic links.

```sh
dotnet run --project tests/Smb.Server.Vfs.Tests -c Release
```

## Filesystem search pattern fixtures

The C# VFS runner reads `file-pattern.json`. From this directory, verify its expected results against the Go standard library on the current OS.

```sh
GOTOOLCHAIN=go1.26.0 go test file_pattern_test.go
```
