# Smb.Authentication

Smb.Authentication is a standalone .NET 10 library for NTLMv2, Kerberos client authentication, and SPNEGO token handling. It uses the repository's pinned SMB client and server profiles. Each authentication exchange has independent challenge and message-protection state.

| Reference surface | .NET |
| --- | --- |
| go-smb2 `NTLMInitiator` and `internal/ntlm.Client` | `NtlmInitiator` with password or NT hash credentials and `NegotiateAsync`, `AuthenticateAsync`, `CompleteAsync`, and `Session` |
| go-smb2 `internal/ntlm.Server` | `NtlmStandaloneServer` with `AddAccount`, `ChallengeAsync`, `AuthenticateAsync`, and `Session` for raw NTLMv2 |
| go-smb-server `ntlmssp.NewServer` and `CredentialLookup` | `NtlmServer.CreateFactory`, `ICredentialLookup` and `MemoryCredentials` for SMB service authentication |
| go-smb-server `NTOWFv2` | `NtlmServer.ComputeResponseKey` |
| Message types, negotiate flags and AV IDs | `NtlmMessageType`, `NtlmFlags`, and `NtlmAvId` |
| NTLM errors | `InvalidNtlmMessageException`, `NtlmShortMessageException`, and `LogonFailedException` |
| go-smb2 `internal/ntlm.Session` | `NtlmSession` with `User`, `SessionKey`, `InfoMap`, `Overhead`, `Sum`, `CheckSum`, `Seal`, and `Unseal`. `Sign` and `Verify` are also available. |
| go-smb2 `internal/spnego` | `SpnegoToken` encodes and decodes `NegTokenInit`, `NegTokenInit2`, and `NegTokenResp`. `SpnegoInitiator` runs the SMB exchange. |
| Local identity callbacks | `AuthenticationCallbacks.WithVerifiedIdentity` wraps a per-exchange authenticator factory. The callback receives the authenticated identity and its cancellation token after verification. It can supply claims such as local group membership. |

On Windows, use `WindowsKerberosInitiator` for Kerberos single sign-on with the current Windows identity. [SMB example](../Smb.Client/README.md#windows-single-sign-on)

For managed Kerberos, pass a caller-owned `KerberosClient` to `KerberosInitiator`. The SMB dialer creates a new exchange for each target host. [Keytab example](../Smb.Client/README.md#kerberos-keytab-authentication)

Use the raw server for the standalone Go challenge layout. Its account table stores derived hashes for explicitly configured users. The SMB server profile uses SPNEGO and a credential lookup. Enable `NtlmServer.CaptureSession` when an application needs the server's message-protection session. Dispose that session when finished. The standalone server and the NTLM initiator manage their own session lifetimes.

The SMB server uses UTF-16LE throughout NTLMv2 account lookup and key derivation. If you provisioned a key with an earlier version of `NtlmServer.ComputeResponseKey` and the password, username or domain contained a supplementary Unicode character, regenerate that key before upgrading.

The default client flags match go-smb2. Set `NtlmInitiator.RequestMessageSealing` to offer NTLM sealing to a peer that supports it. This option affects NTLM message protection and is independent of SMB signing and encryption. Signed messages use separate keys and stream state in each direction. Keep a separate sequence number in each direction and submit protected messages in order. A failed `Unseal` throws and clears the temporary plaintext.

The pinned raw client and server negotiate signed messages without sealing by default. Their signed message bytes are reproduced. The optional sealing path uses the negotiated client-to-server and server-to-client streams. This differs from the Go implementation's fixed stream selection for encryption and decryption, which can break its own protected exchange outside the default flags.

The pinned runtime sources, MD4 algorithm reference and licenses are recorded in the [project LICENSE](../../LICENSE).
