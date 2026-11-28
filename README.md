<img src="assets/icon.svg" width="64" height="64" alt="">

# SMB for .NET

This repository ports the pinned Go SMB server, SMB client, and Kerberos libraries to .NET 10. Direct-TCP networking uses `System.IO.Pipelines`. The three entry points are independently consumable.

| Project | Use |
| --- | --- |
| [Smb.Client](src/Smb.Client/README.md) | Connect to SMB shares, work with remote streams and directories, and enumerate shares. |
| [Smb.Server](src/Smb.Server/README.md) | Embed a server with pluggable authentication and storage. The [runnable host](src/Smb.Host/README.md) includes the example configurations. |
| [Kerberos](src/Kerberos/README.md) | Acquire and verify Kerberos service tickets, use keytabs and credential caches, and handle GSS-API and SPNEGO tokens. |

## Build and run

With the .NET 10 SDK installed, run the xUnit suites from the repository root. The tests are also discoverable in Visual Studio Test Explorer and Rider.

```sh
dotnet test Smb.slnx -c Release
```

To list or filter cases in a single project, use the standard test runner options.

```sh
dotnet test tests/Smb.Client.Tests --list-tests
dotnet test tests/Smb.Client.Tests --filter 'FullyQualifiedName~PacketCodecTests'
```

The default run uses local fixtures. Live interoperability tests require the environments documented with their suites.

For a loopback file server, create a directory, set `SMB_PASSWORD` to the test account's password, and run the host.

```sh
mkdir -p ./share
dotnet run --project src/Smb.Host -- ntlm-auth --addr 127.0.0.1:1445 --dir ./share --user alice --domain WORKGROUP
```

On Windows Server 2025, an existing local file can be bound to a file on the managed SMB share. The probe writes through each path, verifies the backing file, and removes the binding to restore the local file. [BindFlt setup and verification](docs/interop/windows-bindlink.md)

The [porting plan](PORTING-PLAN.md) identifies the pinned revisions and release criteria. Full bug-for-bug parity remains open. The coverage notes document intentional differences in authentication, credential handling, filesystem containment and input validation. [Server differences](src/Smb.Server/README.md#compatibility-decisions) · [Kerberos coverage](src/Kerberos/PORT-COVERAGE.md) · [Client protocol coverage](src/Smb.Client/REFERENCE-COVERAGE.md)

The [interop results](docs/upstream-baseline.md) record both directions of Windows and Samba testing, KDC exchanges, and inherited failures. The [client interop runner](tests/Smb.Client.Tests/README.md) exercises an independent SMB server. The [performance results](tests/performance/README.md) cover transfer throughput, tail latency, frame allocation and teardown.

The [release checklist](docs/release-checklist.md) links verification results to their tested revisions. Public API inventories cover the [server and VFS](src/Smb.Server/GO-API.md), [server authentication](docs/server-auth-api.md), [wire and transport](docs/wire-transport-api/README.md), [standalone SMB client](src/Smb.Client/README.md), and [Kerberos library](docs/kerberos-api/README.md).

Original C# contributions are licensed under MIT. The [project LICENSE](LICENSE) includes the MIT grant and third-party terms and attributions. The [dependency inventory](docs/dependencies.md) records reference versions, archive hashes, licenses and their .NET equivalents. Run `python3 tests/packaging/verify.py` to verify the seven library packages and consume the SMB client, server and Kerberos assemblies independently.
