# Smb.Host

Run `dotnet run --project src/Smb.Host -- --help` from the repository root. The executable listens on port 445 on all interfaces by default. Pass `--addr` to choose the address or port and `--share` to change the single-share name. Pass `--dir` to export an existing directory.

`--addr` accepts the server's TCP listen syntax, including `localhost:1445`, `[::1]:1445`, and `127.0.0.1:0` for an ephemeral loopback port. Every host mode uses the server's logging callback to write one `SMB server listening on <bound endpoint>` line to standard error at startup. [Listener configuration](../Smb.Server/README.md#listener-configuration)

```sh
dotnet run --project src/Smb.Host -- ntlm-auth --addr 127.0.0.1:1445 --dir /path/to/files
```

## Flags

Pass `--database FILE` to store a single disk share in SQLite. Supply the password for the named user through `SMB_PASSWORD`. Reusing the same database path after restarting the host reopens the share.

```sh
dotnet run --project src/Smb.Host -- ntlm-auth --addr 127.0.0.1:1445 --share files --database ./files.db --user alice --require-signing
```

Flags after the mode follow Go's command-line syntax. Use one or two dashes. String options take a separate value or a value after the first `=`, as in `-dir /path/to/files` or `--dir=/path/to/files`. A string value can be empty, contain `=`, or start with a dash. The last occurrence of a flag wins. [Go flag syntax](https://pkg.go.dev/flag@go1.26.0#hdr-Command_line_flag_syntax)

A bare boolean flag sets it to true. Attach explicit values with `=`. Go accepts `1`, `t`, `T`, `true`, `True`, and `TRUE` for true, and `0`, `f`, `F`, `false`, `False`, and `FALSE` for false. The `encrypted` mode always requires SMB 3 encryption.

Parsing stops at `--` or the first positional argument, including a lone `-` or a separate word after a boolean flag. The host ignores the remaining arguments. A help flag (`-h`, `--h`, `-help`, or `--help`) reached while parsing prints usage to stderr and exits with status 0. A flag error prints a diagnostic and usage to stderr and exits with status 2.

## Modes

| Mode | Configuration |
| --- | --- |
| `localdisk` | Local disk with the upstream NTLM `guest` account and empty password. |
| `ntlm-auth` | Local disk with the upstream WORKGROUP accounts `alice` and `bob`. |
| `encrypted` | Local disk with required SMB 3 encryption and the upstream WORKGROUP `alice` account. |
| `multi-share` | Exposes `documents`, `media`, and `scratch` using `--docs`, `--media`, and `--scratch`. |
| `mem-backend` | Sparse in-memory files with the upstream NTLM `guest` account and empty password. |
| `custom-auth` | Local disk with NTLM accounts loaded from `--users users.json`. |
| `kerberos-auth` | Local disk requiring a Kerberos service ticket. Pass `--keytab` for the service keytab. |
| `windows-kerberos-auth` | On Windows, accept Kerberos service tickets using the account running the host. |
| `samba-kerberos-auth` | Same Kerberos backend with defaults for a Samba/AD keytab. A nonempty `--spn` overrides keytab principal selection and `--no-pac` disables PAC decoding. |

The upstream example password for `alice` is `secret`. The upstream example password for `bob` is `password123`. Use `--user NAME --domain DOMAIN` with the `SMB_PASSWORD` environment variable to replace the example accounts with one account, or use `--users` to configure multiple accounts.

Credential JSON property names are case-insensitive. An omitted domain represents the empty domain. The first listed entry for a case-insensitive domain and username supplies the credentials.

```json
[
  {"domain": "WORKGROUP", "username": "files", "password": "example-password"}
]
```

## Windows domain authentication

Run the host under the machine or domain service account associated with the CIFS service principal for the name clients use, such as `cifs/files.example.com`. Windows supplies the service credentials and the authenticated user’s SID and enabled group SIDs.

```powershell
dotnet run --project src/Smb.Host -- windows-kerberos-auth --dir C:\Shares\Files --share files --require-signing
```

Connect to `\\files.example.com\files` using the DNS name associated with the service principal.

## In-memory example

`mem-backend` follows the pinned upstream example. It listens on all interfaces at port 445 by default and exports the `share` tree. NTLM uses the server name `FILESRV` and accepts `guest` with an empty password in either `WORKGROUP` or the empty domain. The managed host also accepts `--addr`, `--share`, `--server-name` and the common authentication overrides shown by `--help`. SIGINT and SIGTERM stop the server on Linux. File contents are kept in memory for the life of the process. As in the pinned memory example, a listen address or bind error is printed to stderr and the process exits with status 0.

Logical file sizes use 64-bit offsets. Writes allocate 4 KiB pages as needed and unwritten regions read as zeros. Setting end-of-file truncates existing bytes. The example retains the Go backend’s UTF-8 byte matching and ordering. It also keeps nested rename aliases for directory entries separated by `/`. Listing through an old nested entry can therefore show the renamed file’s current basename. The pinned example uses Go `path` semantics and treats a backslash in a received name as an ordinary character. Renames preserve unrelated root entries and reject directory cycles.

Each traversal collects and sorts the matching names on its first move and reads each entry's metadata as it yields. As in Go, the traversal holds exclusive access to the backend until it completes or is disposed. Finish or dispose the iterator before starting another operation on the same backend from the same consumer. The managed backend supports moving and disposing the iterator on different threads and honors cancellation while waiting to acquire access. The pinned Go example ignores cancellation.

The example behavior comes from the MIT-licensed [pinned Go source](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/examples/mem-backend/main.go). See the [Go server license](../../LICENSE).
