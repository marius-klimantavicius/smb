# Smb.Host

Run `dotnet run --project src/Smb.Host -- --help` from the repository root. The executable listens on port 445 on all interfaces by default. Pass `--addr` to choose the address or port and `--share` to change the single-share name. Pass `--dir` to export an existing directory.

```sh
dotnet run --project src/Smb.Host -- ntlm-auth --addr 127.0.0.1:1445 --dir /path/to/files
```

| Mode | Configuration |
| --- | --- |
| `localdisk` | Local disk with the upstream NTLM `guest` account and empty password. |
| `ntlm-auth` | Local disk with the upstream WORKGROUP accounts `alice` and `bob`. |
| `encrypted` | Local disk with required SMB 3 encryption and the upstream WORKGROUP `alice` account. |
| `multi-share` | Exposes `documents`, `media`, and `scratch` using `--docs`, `--media`, and `--scratch`. |
| `mem-backend` | In-memory files with the upstream NTLM `guest` account and empty password. Individual files are capped at 64 MiB. |
| `custom-auth` | Local disk with NTLM accounts loaded from `--users users.json`. |
| `kerberos-auth` | Local disk requiring a Kerberos service ticket. Pass `--keytab` for the service keytab. |
| `samba-kerberos-auth` | Same Kerberos backend with defaults for a Samba/AD keytab. `--spn` overrides keytab principal selection and `--no-pac` disables PAC decoding. |

The upstream example password for `alice` is `secret`. The upstream example password for `bob` is `password123`. Use `--user NAME --domain DOMAIN` with the `SMB_PASSWORD` environment variable to replace the example accounts with one account, or use `--users` to configure multiple accounts.

```json
[
  {"domain": "WORKGROUP", "username": "files", "password": "example-password"}
]
```
