# SMB client fixtures

Run the offline checks with the .NET 10 SDK.

```sh
dotnet run --project tests/Smb.Client.Tests
```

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

The Samba profile adds directory and filesystem metadata, Unicode, globbing, server-side copy, and read-only share checks. The signing profile validates required signing and the reference error for unsigned Samba FLUSH interim responses. The pinned server profiles record the reference `FILE_ALL_INFORMATION` and LOGOFF behavior.
