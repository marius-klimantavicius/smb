# SMB server authentication API audit

The server pin is `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. This audit covers the production declarations in `smb/auth`, `smb/ntlmssp`, and `smb/kerberos`. All eight production files in those directories use the default build. The inventory counts 59 declarations and named members, including the members of exported interfaces and structs. [Source pins](upstream-baseline.md#source-integrity)

| Go package | Public managed API | Internal implementation | Managed difference | Outside scope | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| `smb/auth` | 14 | 0 | 0 | 5 | 19 |
| `smb/ntlmssp` | 31 | 0 | 1 | 0 | 32 |
| `smb/kerberos` | 7 | 1 | 0 | 0 | 8 |
| **Total** | **52** | **1** | **1** | **5** | **59** |

To regenerate the declaration list, run the existing extractor with these three package paths against a Go server Git checkout containing the pin. It reads the pinned tree directly and evaluates the Go constant blocks.

```sh
audit_dir=$(mktemp -d)
sed 's#"smb/wire", "smb/transport"#"smb/auth", "smb/ntlmssp", "smb/kerberos"#' \
  docs/wire-transport-api/inventory.go > "$audit_dir/inventory.go"
GOTOOLCHAIN=go1.26.0 go run "$audit_dir/inventory.go" /path/to/go-smb-server
```

## `smb/auth`

| Go declaration or member | Classification | Managed equivalent |
| --- | --- | --- |
| `Identity` | Public | `Smb.Authentication.Identity` |
| `Identity.Username` | Public | `Identity.Username` |
| `Identity.Domain` | Public | `Identity.Domain` |
| `Identity.SID` | Public | `Identity.Sid` |
| `Identity.Groups` | Public | `Identity.Groups` |
| `AcceptResult` | Public | `Smb.Authentication.AcceptResult` |
| `AcceptResult.OutputToken` | Public | `AcceptResult.OutputToken` |
| `AcceptResult.Identity` | Public | `AcceptResult.Identity` |
| `AcceptResult.SessionKey` | Public | `AcceptResult.SessionKey` |
| `Authenticator` | Public | `IAuthenticator` |
| `Authenticator.Accept` | Public | `IAuthenticator.AcceptAsync` with a cancellation token |
| `Factory` | Public | `AuthenticatorFactory`, configured through `SmbServerOptions.Authentication` |
| `ErrLogonFailed` | Public | `LogonFailedException` |
| `AlwaysAllowFactory` | Public | `GuestAuthentication.CreateFactory` returns an explicit guest identity with a null session key. |
| `RelayFunc` | Outside scope | Relay API |
| `RelayFactory` | Outside scope | Relay API |
| `RelayAuthenticator` | Outside scope | Relay API |
| `NewRelayAuthenticator` | Outside scope | Relay API |
| `RelayAuthenticator.Accept` | Outside scope | Relay API |

Applications can enrich the verified local identity with `AuthenticationCallbacks.WithVerifiedIdentity`. The callback receives an identity and cancellation token once the wrapped exchange returns an identity and a nonempty session key. It can set `Sid` and `Groups` while the wrapper preserves the output token and session key. The managed SMB server retains the accepted identity on the session. The upstream `examples/relay-auth` example belongs to the scoped-out relay surface. [Pinned auth contract](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/auth/auth.go) · [Managed contract](../src/Smb.Authentication/Authentication.cs) · [Local callback](../src/Smb.Authentication/AuthenticationCallbacks.cs) · [SMB session setup](../src/Smb.Server/ServerCommands.cs)

The managed server requires session signing when configured by the server or requested in the client's final SESSION_SETUP security mode. Either requirement needs a session key. NTLMv2 SMB 3.0.2 fixtures verify signed tree and oplock exchanges under each policy. The earlier managed revision `bc01904` and pinned Go `d07dc723` did not apply the client requirement. [Managed session setup](../src/Smb.Server/ServerCommands.cs) · [Signing fixtures](../tests/Smb.Server.Tests/ServerTests.cs) · [MS-SMB2 session signing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5ed93f06-a1d2-4837-8954-fa8b833c2654)

## `smb/ntlmssp`

| Go declaration or member | Classification | Managed equivalent |
| --- | --- | --- |
| `MsgNegotiate` | Public | `NtlmMessageType.Negotiate` (`0x00000001`) |
| `MsgChallenge` | Public | `NtlmMessageType.Challenge` (`0x00000002`) |
| `MsgAuthenticate` | Public | `NtlmMessageType.Authenticate` (`0x00000003`) |
| `FlagNegotiateUnicode` | Public | `NtlmFlags.Unicode` (`0x00000001`) |
| `FlagNegotiateOEM` | Public | `NtlmFlags.Oem` (`0x00000002`) |
| `FlagRequestTarget` | Public | `NtlmFlags.RequestTarget` (`0x00000004`) |
| `FlagNegotiateSign` | Public | `NtlmFlags.Sign` (`0x00000010`) |
| `FlagNegotiateSeal` | Public | `NtlmFlags.Seal` (`0x00000020`) |
| `FlagNegotiateLMKey` | Public | `NtlmFlags.LanManagerKey` (`0x00000080`) |
| `FlagNegotiateNTLM` | Public | `NtlmFlags.Ntlm` (`0x00000200`) |
| `FlagNegotiateAlwaysSign` | Public | `NtlmFlags.AlwaysSign` (`0x00008000`) |
| `FlagNegotiateExtSecurity` | Public | `NtlmFlags.ExtendedSessionSecurity` (`0x00080000`) |
| `FlagNegotiateTargetInfo` | Public | `NtlmFlags.TargetInfo` (`0x00800000`) |
| `FlagTargetTypeDomain` | Public | `NtlmFlags.TargetTypeDomain` (`0x00010000`) |
| `FlagTargetTypeServer` | Public | `NtlmFlags.TargetTypeServer` (`0x00020000`) |
| `FlagTargetTypeShare` | Public | `NtlmFlags.TargetTypeShare` (`0x00040000`) |
| `FlagNegotiateVersion` | Public | `NtlmFlags.Version` (`0x02000000`) |
| `FlagNegotiate128` | Public | `NtlmFlags.Negotiate128` (`0x20000000`) |
| `FlagNegotiateKeyExch` | Public | `NtlmFlags.KeyExchange` (`0x40000000`) |
| `FlagNegotiate56` | Public | `NtlmFlags.Negotiate56` (`0x80000000`) |
| `NTOWFv2` | Public | `NtlmServer.ComputeResponseKey` |
| `ErrInvalidNTLMMessage` | Public | `InvalidNtlmMessageException` |
| `ErrShortMessage` | Public | `NtlmShortMessageException`, derived from `InvalidNtlmMessageException`. Go's parser uses the invalid-message sentinel for short messages. |
| `MemoryCredentials` | Public | `Smb.Authentication.MemoryCredentials` |
| `NewMemoryCredentials` | Public | `new MemoryCredentials()` |
| `MemoryCredentials.Add` | Public | `MemoryCredentials.Add` |
| `MemoryCredentials.AddKey` | Public | `MemoryCredentials.AddKey` enforces a 16-byte response key and copies the input. |
| `MemoryCredentials.LookupNTOWFv2` | Public | `MemoryCredentials.LookupNtOwfV2Async` returns a copy of the stored key on success. |
| `CredentialLookup` | Public | `ICredentialLookup` |
| `CredentialLookup.LookupNTOWFv2` | Public | `ICredentialLookup.LookupNtOwfV2Async` |
| `ErrUnknownUser` | Managed difference | A managed lookup returns `null` when the account is absent. SMB authentication reports `LogonFailedException` for both an absent account and a failed proof. |
| `NewServer` | Public | `NtlmServer.CreateFactory` creates a fresh acceptor for each exchange. |

The server's message structs and SPNEGO wrappers are implementation details. For typed SPNEGO messages, the managed public API is `SpnegoToken`. The managed server checks ASN.1 framing and NTLMv2 field boundaries, requires extended session security, and verifies the authenticate MIC when declared. The authentication tests cover those checks alongside the pinned bytes. [Pinned NTLMSSP package](https://github.com/sonroyaalmerol/go-smb-server/tree/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/ntlmssp) · [Managed messages and flags](../src/Smb.Authentication/NtlmMessages.cs) · [Managed server](../src/Smb.Authentication/NtlmServer.cs) · [Credential lookup](../src/Smb.Authentication/MemoryCredentials.cs) · [SPNEGO codec](../src/Smb.Authentication/SpnegoToken.cs) · [Rejection and vector tests](../tests/Smb.Authentication.Tests/AuthenticationTests.cs)

## `smb/kerberos`

| Go declaration or member | Classification | Managed equivalent |
| --- | --- | --- |
| `Option` | Public | `KerberosServiceOptions` groups the configurable values. |
| `WithMaxClockSkew` | Public | `KerberosServiceOptions.MaxClockSkew`, defaulting to five minutes, including when set to zero |
| `WithKeytabPrincipal` | Public | `KerberosServiceOptions.KeytabPrincipal` |
| `WithLogger` | Public | `KerberosServiceOptions.Logger` takes an `Action<string>` for service diagnostics. The Go and managed implementations emit their own messages. |
| `WithoutPAC` | Public | `KerberosServiceOptions.DecodePac = false` |
| `NewServer` | Public | `KerberosAuthentication.CreateFactory(Keytab, KerberosServiceOptions?)` |
| `Authenticator` | Internal | `KerberosAuthentication` implements the concrete adapter privately. Consumers obtain it through `AuthenticatorFactory` as `IAuthenticator`. |
| `Authenticator.Accept` | Public | `IAuthenticator.AcceptAsync` on the returned adapter |

Go uses best-effort PAC decoding by default. The managed SMB adapter has the same PAC policy when called without options. An explicit `KerberosServiceOptions` instance defaults to strict handling of an invalid PAC unless the caller selects `RequireValidPac = false`. Both SMB adapters can return verified PAC group SIDs. The managed service verifies the ticket and authenticator, checks replay, and chooses the initiator subkey when present or the ticket key otherwise. [Pinned Kerberos adapter](https://github.com/sonroyaalmerol/go-smb-server/blob/d07dc723a2926177b4bc20c806d95cb2c3b1c70a/smb/kerberos/kerberos.go) · [Managed adapter](../src/Smb.Server/KerberosAuthentication.cs) · [Managed service and options](../src/Kerberos/KerberosService.cs) · [PAC policy tests](../tests/Smb.Server.Tests/KerberosAdapterTests.cs)

## Verification

- The Release packaging verifier built all seven libraries and used an empty NuGet cache and local feed for its three independent consumers. The `Smb.Server` consumer completed a local NTLMv2/SPNEGO exchange, checked that the callback ran after verification and supplied SID and group metadata, configured a Kerberos factory through the four options above, and started the SMB listener with the NTLM factory. [Package verifier](../tests/packaging/verify.py)
- The pinned server's three NTLMSSP tests passed. The server and client oracles regenerated 13 exchange rows and 17 NTLM protection and SPNEGO rows byte for byte from the pinned module archives. The managed authentication test executable passed with those fixtures. [Oracle commands and fixtures](../tests/Smb.Authentication.Tests/Reference/README.md)
- The nine pinned Kerberos acceptor tests and `TestPortKerberosAcceptor` passed. The shared synthetic exchanges cover raw and SPNEGO-wrapped Kerberos GSS tokens with either key source. The managed adapter checks the returned identity and response, signs the SMB tree exchange using the agreed key, and verifies the existing rejection cases. [Go and managed comparison](../tests/Smb.Server.Tests/Reference/upstream-tests.md#kerberos-acceptor)
