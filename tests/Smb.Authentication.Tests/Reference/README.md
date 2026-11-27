# NTLMv2 authentication reference fixtures

The client fixtures use go-smb2 v1.1.0 at `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. The server fixtures use go-smb-server at `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. Both runners create an isolated synthetic identity and set test entropy. The client runs against challenge inputs with the same test timestamp and different key exchange flags. The server uses its real clock for the local authentication check. That clock does not affect the printed server vectors.

Copy [the client oracle](client/port_auth_oracle_test.go) into the root of a clean checkout of the pinned client and run this command there.

```sh
GOTOOLCHAIN=go1.22.2 go test -v -run '^TestPortAuthClientOracle$' .
```

Copy [the server oracle](server/port_auth_oracle_test.go) into `smb/ntlmssp` in a clean checkout of the pinned server and run this command from the repository root.

```sh
GODEBUG=cryptocustomrand=1 GOTOOLCHAIN=go1.26.0 go test -v -run '^TestPortAuthServerOracle$' ./smb/ntlmssp
```

Save the hexadecimal output rows in [port-auth-vectors.txt](port-auth-vectors.txt). Run the managed comparisons and rejection tests from the port repository root.

```sh
dotnet run --configuration Release --project tests/Smb.Authentication.Tests/Smb.Authentication.Tests.csproj
```

## Scope and compatibility

`Smb.Authentication` covers NTLMv2 client credentials, per-exchange server authentication, explicit guest access, and the SPNEGO messages used for SMB login. MD4 and RC4 are local NTLM-specific implementations. The library uses .NET APIs for HMAC-MD5, randomness, ASN.1, and fixed-time comparisons. The fixture programs use synthetic data created for this port.

The managed parser requires a valid ASN.1 envelope and consistent NTLMv2 field boundaries. It checks the authenticate MIC when the client declares one and requires Extended Session Security for NTLMv2. The client checks the final SPNEGO state when the server supplies a completion token. These are stricter than the permissive paths in the pinned Go code. The managed NTLMv2 server uses UTF-16LE for account names, passwords, domains, and challenge names. A client/server exchange verifies supplementary characters and the original authenticated identity. Pinned Go narrows supplementary characters to one code unit. Stored keys computed with the older encoding for these accounts must be regenerated from the account credentials.

The authenticated key is available to the calling SMB connection for SMB signing and encryption. RC4 in this library serves NTLM key exchange and NTLM message signatures. Credential forwarding and relay are outside this implementation.

## Username casing

The server, client initiator and standalone acceptor uppercase the username only for NTLMv2 response-key derivation. The computed key for `ıpek` matches `Ipek` with the same password and domain. The account lookup and the authenticated identity retain the original spelling.

The managed test checks the UTF-8 digest of the uppercased sequence of all Unicode scalars against the standalone Go oracle. Go 1.22.2 and Go 1.26.0 both use Unicode 15.0.0 and produced identical digests. The optional `-ranges` argument emits the table used by the managed implementation.

```sh
GOTOOLCHAIN=go1.22.2 go run tests/Smb.Authentication.Tests/Reference/username_uppercase_oracle.go
GOTOOLCHAIN=go1.26.0 go run tests/Smb.Authentication.Tests/Reference/username_uppercase_oracle.go
python3 tests/Smb.Client.Tests/Reference/run-client-example.py --custom-auth
```

The mixed SMB replay includes the dotless-i account on both servers. Both clients completed signed session setup, wrote and read back the fixture, deleted it, and rejected an incorrect password before tree connect. Both clients reproduced the pinned Go host’s existing LOGOFF signature error after cleanup. [Host workflow](../../Smb.Host.Tests/Reference/README.md#custom-authentication)

## Message protection and raw NTLM service

Copy [the protection oracle](client/port_ntlm_protection_oracle_test.go) into `internal/ntlm` of a disposable checkout of the pinned client. Run it from that checkout's root. Set `port_root` to this repository's absolute path.

```sh
GODEBUG=cryptocustomrand=1 GOTOOLCHAIN=go1.26.0 go test -v -run '^TestPortNtlmProtectionOracle$' ./internal/ntlm \
  | rg '^protection-' > "$port_root/tests/Smb.Authentication.Tests/Reference/ntlm-protection-vectors.txt"
```

The fixture covers signatures from both sides, signed-message sealing, client-side ciphertext, and the raw NTLM service challenge and authenticate bytes. The raw challenge input contains a fixed server nonce. A second valid challenge supplies a fixed timestamp so its authenticate vector can be regenerated. The SPNEGO vectors cover both negotiation token forms, including Init2 with the pinned hints.

The managed tests also run a complete raw challenge, verify protected data in both directions and check the local identity callback. All accounts are synthetic.
