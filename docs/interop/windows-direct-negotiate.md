# Windows direct SMB2 negotiation comparison

The different dialect and signing fields in the reused-endpoint run follow from the server configurations. Go and C# returned identical Direct TCP negotiation responses under matched settings, apart from each server's randomly generated GUID. Requiring signing on the C# server set its response security mode to `0x0003` at both dialect ceilings. The required bit describes the server's own policy. [MS-SMB2 NEGOTIATE response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/63abf97c-0d09-47e2-88d6-6bfa552949a5)

## Original Windows inputs

After the signed Samba control, Windows Server 2022 build 20348.587 and Windows Server 2025 build 26100.32230 sent the same recorded direct SMB2 NEGOTIATE to both backends. The message ID was `0`, the SMB2 header's `SIGNED` bit was clear, and the request `SecurityMode` was exactly `0x0002` (client signing required). The ordered dialect list was `0x0210, 0x0300, 0x0302, 0x0311`. The retained excerpts record the signed bit, security mode, and dialects. The remaining header flags, capability bits, and context bytes are unspecified in those excerpts. See `docs/interop/windows-native.md` and `docs/interop/windows-native.txt` in `4630003`, particularly the reused-endpoint excerpts starting at lines 145 and 334 of the text log.

| Backend in the native run | Server configuration | Recorded dialect | Recorded response `SecurityMode` |
| --- | --- | --- | --- |
| Pinned Go `examples/ntlm-auth` | `server.WithDialect(0x0210)`. The Go server advertises signing enabled and exposes no required-signing option. | `0x0210` | `0x0001` |
| C# `Smb.Host ntlm-auth` | Maximum `0x0302`, corresponding to `--dialect 0302`, with `--require-signing`. | `0x0302` | `0x0003` |

Both fixtures used NTLM against the sample share with encryption optional. Both native clients closed the direct connection before `SESSION_SETUP` and retried with a multi-protocol wrapper. The cause of that disconnect and native file serving remain open for both implementations.

## Matched loopback runs

The independent probe constructs a valid, unsigned SMB2 NEGOTIATE with message ID `0` and the exact offer and signing fields recorded for the reused endpoints. The remaining request fields are synthetic. It uses a fixed client GUID, capabilities `0x44`, a request for 32 credits, a SHA-512 preauthentication context with a fixed 32-byte salt, and an encryption context offering AES-128-CCM and AES-128-GCM. The probe also tests the offers captured against Samba with guest defaults. Both include `0x0202` before the four reused-endpoint dialects, with request `SecurityMode` of `0x0001` for the Server 2022 control and `0x0002` for the Server 2025 control.

Every input produced `STATUS_SUCCESS` and the following values. Each paired server received identical request bytes for a given input.

| Server ceiling | Go dialect / security mode | C# with signing enabled | C# with signing required |
| --- | --- | --- | --- |
| SMB 2.1 | `0x0210 / 0x0001` | `0x0210 / 0x0001` | `0x0210 / 0x0003` |
| SMB 3.0.2 (default) | `0x0302 / 0x0001` | `0x0302 / 0x0001` | `0x0302 / 0x0003` |

The six matched pairs differed only in `ServerGuid`. The six additional required-signing comparisons differed only in `ServerGuid` and the required-signing bit. The responses granted 8,191 credits, advertised capabilities `0x00000004`, reported I/O limits of 65,536 bytes for transactions and 1,048,576 bytes each for reads and writes, and carried an empty security buffer. The original Windows result follows from pairing the SMB 2.1 Go row with the required-signing SMB 3.0.2 C# row.

The probe stops after negotiation and runs entirely on ephemeral loopback ports. The same matrix passed with C# Release builds from the native run's `4618261` and the follow-up baseline `5935640`. The managed server's separate Release suite passed its authentication continuation, required-signing enforcement, and session isolation checks at `5935640`.

## Reproduce

The comparison uses Python 3.10 or later, Go 1.26.0, and the .NET 10 SDK. It builds the pinned Go module at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`, using the pristine NTLM example for the default and adding only `WithDialect(0x0210)` to a temporary copy for the SMB 2.1 ceiling.

```sh
dotnet build src/Smb.Host/Smb.Host.csproj -c Release -p:RestoreLockedMode=true
python3 tests/Smb.Server.Tests/compare-native-negotiate.py src/Smb.Host/bin/Release/net10.0/Smb.Host.dll
```
