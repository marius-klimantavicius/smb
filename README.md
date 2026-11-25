<img src="assets/icon.svg" width="64" height="64" alt="">

# SMB for .NET

This repository ports the pinned Go SMB server, SMB client, and Kerberos libraries to .NET 10. Direct-TCP networking uses `System.IO.Pipelines`. The three entry points are independently consumable.

| Project | Use |
| --- | --- |
| [Smb.Client](src/Smb.Client/README.md) | Connect to SMB shares, work with remote streams and directories, and enumerate shares. |
| [Smb.Server](src/Smb.Server/README.md) | Embed a server with pluggable authentication and storage. The [runnable host](src/Smb.Host/README.md) includes the example configurations. |
| [Kerberos](src/Kerberos/README.md) | Acquire and verify Kerberos service tickets, use keytabs and credential caches, and handle GSS-API and SPNEGO tokens. |

## Build and run

Install the .NET 10 SDK, then build the solution. The offline tests are executable projects and return a nonzero exit code on failure.

```sh
dotnet build Smb.slnx -c Release
for project in tests/*.Tests/*.csproj; do
    dotnet run --project "$project" -c Release --no-build || exit 1
done
```

For a loopback file server, create a directory, set `SMB_PASSWORD` to the test account's password, and run the host.

```sh
mkdir -p ./share
dotnet run --project src/Smb.Host -- ntlm-auth --addr 127.0.0.1:1445 --dir ./share --user alice --domain WORKGROUP
```

The [porting plan](PORTING-PLAN.md) identifies source revisions and completion criteria. The [interop results](docs/upstream-baseline.md) record which operations passed, which upstream quirks were reproduced, and which combinations failed on both implementations. The [dependency inventory](docs/dependencies.md) records reference versions, archive hashes, licenses and their .NET equivalents. Coverage and implementation differences are tracked in the component documentation. The [client interop runner](tests/Smb.Client.Tests/README.md) exercises an independent SMB server.
