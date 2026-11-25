# Port coverage

The pinned reference is gokrb5 v8.4.4 at commit 47cd2e7744531465a983bf457bac38e6ad8f4684. Go 1.22.2 generated the deterministic cryptographic vectors. The repository-wide baseline separately ran the upstream suite with Go 1.26.0.

The [Go API mapping](REFERENCE-API.md) lists the C# entry points and the compatibility choices for named upstream APIs.

| Go package | C# entry points | Evidence |
| --- | --- | --- |
| gokrb5 | Assembly `Kerberos`, namespace `Smb.Kerberos` | Standalone Release build and NuGet package |
| asn1tools | `KerberosAsn` for length encoding and application wrapping | DER message fixtures |
| iana and subpackages | `KerberosIana` and typed enums | Original numeric assignments and Go aliases |
| config | `KerberosConfiguration`, `KerberosLibraryDefaults`, `KerberosRealmConfiguration`, `KerberosEndpoint`, `KerberosConfigurationException` | Config file, typed invalid and unsupported settings, admin host password-port fallback, loopback DNS SRV ordering and fallback, and live explicit KDC endpoints |
| types | `PrincipalName`, `EncryptionKey`, `EncryptedData`, `KerberosFlags`, `KerberosChecksum`, `HostAddress`, `AuthorizationData`, `KdcIssuedAuthorizationData`, `ConditionalAuthorizationData`, `KerberosTypedData`, `PreauthenticationData`, `EncryptionTypeInfo`, `KerberosAuthenticator` | Go/MIT ASN.1 vectors, including extended flag bit strings and signed and large key version values |
| credentials | `CredentialCache`, `CredentialCacheEntry`, `CredentialCache.GetClientCredentials`, `KerberosCredentials`, `ActiveDirectoryCredentials`, `KerberosIdentity`, client password/keytab/cache constructors | Go-validated FILE v1–v4 fixtures, native MIT client cache, multi-component cache identities compared with pinned Go JSON and gob, Go gob in both directions, redacted JSON |
| keytab | `Keytab`, `KeytabEntry` | Go and native MIT version 1 fixtures, exact Go version 1 re-encoding, pinned version 2 keytabs, and MIT/Samba AD acceptors |
| crypto, crypto/common, crypto/etype, crypto/rfc3961, crypto/rfc3962, crypto/rfc4757, crypto/rfc8009 | `KerberosCryptography`, `EncryptionProfile` | Go reference output across all six profiles, including repeated-component Triple DES |
| messages | `Ticket`, `ApplicationRequest`, `ApplicationReply`, `ApplicationReplyPart`, `KdcRequest`, `KdcRequestBody`, `KdcReply`, `KdcReplyPart`, `KerberosErrorMessage`, `KerberosSafeMessage`, `KerberosPrivateMessage`, `ProtectedMessageBody`, `KerberosCredentialMessage` | Pinned wire fixtures and live AS/TGS/AP exchanges |
| krberror | `KerberosException`, `KerberosErrorMessage`, `KerberosOperationError` | Pinned KRB-ERROR bytes, Go operation chain format and live preauthentication errors |
| client | `KerberosClient`, `KerberosClientOptions`, `KdcExchangeResult`, `KdcTransport`, `IKdcTransport` | MIT and Samba AD. TCP and UDP, caller-configured and generated AS/TGS requests, password, keytab, FILE cache, trusted realm, user-to-user acquisition, cached service-ticket renewal, and two short-ticket timer refreshes |
| kadmin | `PasswordChangeData`, `PasswordChangeRequest`, `PasswordChangeReply`, `PasswordChangeResult`, `KerberosClient.ChangePasswordAsync` | Go packet fixtures and MIT password change, login with replacement, restoration, and login with original |
| gssapi | `IGssMechanism`, `IGssContextToken`, `GssContextResult`, `GssStatus`, `GssMechanismIdentifiers`, `GssContextFlags`, `GssTokenFlags`, `GssMicToken`, `GssWrapToken` | Go MIC and integrity Wrap vectors, context token status and OID tests |
| service | `KerberosService`, `KerberosServiceOptions`, `KerberosAcceptance`, `KerberosReplayCache`, `KerberosHttp.AuthenticateBasicAsync` | MIT and AD token acceptance, shared replay rejection, subkey selection, and PAC groups |
| spnego | `SpnegoMechanism`, `SpnegoToken`, `Spnego`, `SpnegoInitialToken`, `SpnegoResponseToken`, `KerberosMechanismToken`, `KerberosHttp`, `KerberosHttpClient`, `KerberosCookieSessions` | Go wire and Gorilla cookie vectors, standalone context establishment and replay rejection with MIT, HTTP SPNEGO with MIT/AD, and pinned Go decoding managed session cookies |
| pac | `KerberosPac`, `PacLogonInfo`, `PacDelegationInfo`, `PacDeviceInfo`, `PacClaims`, `VerifiedKerberosPac` | Signed Go and Samba AD PACs, Go logon and claim fixtures, independent Samba device and delegation NDR metadata packets decoded by Go, and the pinned HPACK compression quirk |
| examples | README client and service samples, `examples/Kerberos.Http` with cancellable periodic ticket requests, live test scenarios for keytab, cache, password, and renewals | MIT and Samba AD end to end |

## Behavior and remaining verification

- The credential gob codec preserves Go registration names and wire schemas for structs, typed maps, mixed interface slices, numeric aliases, exact Go timestamps and opaque custom-marshaled values. `GoAttributes` and `SetGoAttribute` expose these values. Managed JSON encoding projects the values to JSON and omits the Go registration metadata. Custom-marshaled application data round-trips as inert bytes. JSON diagnostics omit secret key material.
- Ticket grants come from a KDC. The KRB-CRED encrypted payload and PAC credential buffers remain opaque. Ticket issuance and delegated credential extraction are outside the port.
- The process-wide replay cache expires entries periodically, with the retention set by first use, and checks and adds atomically. A custom time provider gets a separate cache for deterministic verification. Standalone service verification rejects a presented invalid PAC by default. The SMB adapter treats PAC errors as best-effort.
- The Triple DES compatibility path handles adjacent components that the BCL rejects. AES-256 SHA-384 reports the upstream 24-byte seed and integrity key size, and uses the 32-byte encryption key required by AES.
- The XPRESS Huffman tag follows gokrb5's pinned RPC dependency by decoding HPACK Huffman. LZNT1 and plain XPRESS remain unsupported in both.
- MIC and integrity-only Wrap token behavior matches the pinned Go implementation. Complete GSS sealing, client verification of AP-REP mutual authentication, and general FAST armoring are beyond the pinned Go implementation.
- The KDC and application DER codecs preserve extended flag bit strings. The Go comparisons span 32 to 73 bits and include non-byte-aligned values.
- When re-encoding a v1 keytab that it has read, gokrb5 writes the normalized component count without the realm. The managed codec reproduces those bytes and the reference decoder's rejection of that fixture. Native MIT 1.22.3 `klist` decoded the original v1 record as KVNO 257 for `cifs/fixture.example@SMB.TEST`. On the Go re-encoded fixture it reported KVNO 120 for `cifs@SMB.TEST`.
- The service address override maps to `KerberosServiceOptions.ClientAddress`. Configure `noaddresses = true` for the rootless Podman KDC fixture so translated source addresses do not invalidate address-bound tickets.
- The isolated upstream `gokrb5:kdc-latest` served all six encryption profiles. All twelve combinations of profile and password or keytab completed AS exchange, TGS exchange and strict service verification on Linux and Windows Server 2022 and 2025. The standalone exchange and SPNEGO mechanism APIs passed live on all three operating systems. On the same KDC, the Go and managed cache lookups both attempted to renew an expired service ticket and returned a cache miss after the KDC rejected the service-ticket authenticator with `KRB_AP_ERR_BAD_INTEGRITY`.
- Network fixtures cover split TCP length prefixes, truncated replies, a 257 KiB KDC reply, and DNS UDP-to-TCP fallback. The UDP receive buffer matches Go's 4096-byte limit. On Linux an oversized datagram is truncated and the message decoder rejects its incomplete DER.
- Differential fixtures cover legacy FILE cache v1–v4 and keytab v1. Native MIT 1.22.3 `klist` read all four FILE cache versions.
