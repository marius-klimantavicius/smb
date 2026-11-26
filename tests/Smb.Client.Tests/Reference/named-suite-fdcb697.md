# Pinned go-smb2 named suite at `fdcb697`

The unmodified go-smb2 v1.1.0 suite reproduced every ordinary named outcome and diagnostic on both project hosts and on Samba. The disk and memory examples continue to differ at directory creation, enumeration, and cleanup. The replay found no managed-only ordinary regression.

The paired client replay compares the same ordinary filesystem checks with the managed client. [Managed and Go client comparison](named-filesystem-comparison.md)

## Pass, fail, and skip counts

All 35 named tests ran per invocation at SMB 3.0 with NTLMv2 and the upstream default credit balance. The suite has 14 live cases and 21 offline cases. The entries below are pass / fail / skip.

| Target | Ordinary | Client requires signing | Server requires signing | Server requires encryption |
| --- | --- | --- | --- | --- |
| Pinned Go disk | 22 / 13 / 0 | 22 / 13 / 0 | — | 22 / 13 / 0 |
| Managed disk | 22 / 13 / 0 | 22 / 13 / 0 | 22 / 13 / 0 | 22 / 13 / 0 |
| Pinned Go memory | 26 / 8 / 1 | 26 / 8 / 1 | — | — |
| Managed memory | 26 / 8 / 1 | 26 / 8 / 1 | 26 / 8 / 1 | 26 / 8 / 1 |
| Samba 4.22.10 | 35 / 0 / 0 | 34 / 1 / 0 | 34 / 1 / 0 | 35 / 0 / 0 |

The dashes mark policies unavailable in the pinned Go examples. The plaintext replay verified SMB 3.0 and signed file traffic. Negotiation advertised signing-required mode on the configured side in the client- and server-signing profiles. The encryption profiles negotiated the session encryption flag and exchanged encrypted transforms. [Existing protection profiles](dialect-matrix.md#settings-and-verification) · [Header observer](../../../docs/interop/Linux/observe.py)

## Named outcomes

The disk and memory columns each apply to both project hosts under every exercised policy. They match the checked-in disk JSON and the earlier `29fd4d4` memory record case by case, including diagnostics after normalizing process IDs. Samba matched its ordinary 35-pass control in ordinary and encryption-required mode. Its only outcome change from ordinary mode was `TestListSharenames` under either required-signing policy. The pinned client rejected Samba's unsigned interim SRVSVC IOCTL reply (`STATUS_PENDING`) with `invalid response error: signing required`. The earlier signed SMB 3.0.2 run recorded the same failure. [Disk baseline](reference-suite.json) · [Memory baseline](../README.md#in-memory-hosts) · [Earlier Samba signing result](../../../docs/interop/Linux/standalone-client-ca8fd93.md#samba-path-and-file-workflows)

| Case | Go and managed disk | Go and managed memory | Samba ordinary |
| --- | --- | --- | --- |
| `TestBase` | Pass | Pass | Pass |
| `TestChmod` | Fail | Fail | Pass |
| `TestChtimes` | Fail | Pass | Pass |
| `TestContextError` | Pass | Pass | Pass |
| `TestCopyBufferPartialRead` | Pass | Pass | Pass |
| `TestDir` | Pass | Pass | Pass |
| `TestDirFS` | Fail | Fail | Pass |
| `TestFile` | Fail | Fail | Pass |
| `TestGlob` | Fail | Fail | Pass |
| `TestGlobFS` | Fail | Fail | Pass |
| `TestIsXXX` | Fail | Fail | Pass |
| `TestKDF` | Pass | Pass | Pass |
| `TestListSharenames` | Fail | Fail | Pass |
| `TestMatch` | Pass | Pass | Pass |
| `TestReaddir` | Fail | Fail | Pass |
| `TestRemoveAll` | Fail | Pass | Pass |
| `TestRename` | Fail | Pass | Pass |
| `TestServerSideCopy` | Fail | Pass | Pass |
| `TestSign` | Pass | Pass | Pass |
| `TestSimplifyPattern` | Pass | Pass | Pass |
| `TestSymlink` | Fail | Skip | Pass |
| `TestValidateMountPath` | Pass | Pass | Pass |
| `internal/crypto/ccm.Test` | Pass | Pass | Pass |
| `internal/crypto/cmac.TestCMAC` | Pass | Pass | Pass |
| `internal/ntlm.TestClientServer` | Pass | Pass | Pass |
| `internal/ntlm.TestEncryptedSessionKey` | Pass | Pass | Pass |
| `internal/ntlm.TestNtlmv2ClientChallenge` | Pass | Pass | Pass |
| `internal/ntlm.TestNtowfv2` | Pass | Pass | Pass |
| `internal/ntlm.TestSeal` | Pass | Pass | Pass |
| `internal/ntlm.TestSealKey` | Pass | Pass | Pass |
| `internal/ntlm.TestSessionBaseKey` | Pass | Pass | Pass |
| `internal/ntlm.TestSignKey` | Pass | Pass | Pass |
| `internal/spnego.TestDecodeNegTokenResp` | Pass | Pass | Pass |
| `internal/spnego.TestEncodeNegTokenInit` | Pass | Pass | Pass |
| `internal/spnego.TestEncodeNegTokenResp` | Pass | Pass | Pass |

## Directory listing and cleanup

- On both disk hosts, 12 tests stopped at their first `Mkdir` with a collision and left 12 empty directories. The ordinary named suite sent zero QUERY_DIRECTORY requests to either disk host. The separate seeded disk probe reached listing and deletion. Both hosts listed `seeded.txt` in the nested directory, returned `nested\seeded.txt` from the glob, and removed the seeded nonempty tree. All 33 probe observations and both sets of disk snapshots matched the baseline.
- On both memory hosts, `TestReaddir` reported a content length of zero. `TestDirFS`, `TestGlobFS`, and `TestGlob` retained their baseline diagnostics. Both ordinary runs returned `STATUS_NO_MORE_FILES` to all 12 QUERY_DIRECTORY requests. The backends treated backslashes in the client paths as literal characters. `TestRemoveAll` passed after deleting its top-level directory and left three names containing literal backslashes from that case. A fresh connection listed 36 leftover names on each memory host in every exercised profile. A rerun of the historical managed revision `29fd4d4` produced the same 36 names after normalizing the process ID.
- The Samba ordinary suite received 32 successful directory replies, 32 end-of-directory replies and three `STATUS_NO_SUCH_FILE` replies. Every Samba run left the writable share empty.
- The suite defers unmount and LOGOFF without checking their return values. In the plaintext captures both project hosts returned signed success on all three TREE_DISCONNECT requests and on LOGOFF. The required-encryption disk captures ended with the pinned Go host's existing plaintext unsigned LOGOFF success and a managed encrypted reply. [Earlier teardown observations](dialect-matrix.md#results)

## Provenance and replay

- The client came from the Git archive of tag `v1.1.0`, resolved to `82da9adcf15307deb147fbe4a0732d0e0b657e2c`. The server examples came from the Git archive of `d07dc723a2926177b4bc20c806d95cb2c3b1c70a`. The module ZIP SHA-256 digests also matched the published pins. Both Go builds used Go 1.26.0. [Source integrity](../../../docs/upstream-baseline.md#source-integrity)
- The managed host was built in Release from Git archive `fdcb69736ea63ed0a758beff21718891d7e04d9b` using .NET SDK 10.0.114 and runtime 10.0.14. The later integrated revision `0160560` had identical production sources under `src/`.
- The Samba fixture used `4.22.10-r0` of `samba-server` and `samba-common-tools` on Alpine image `sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2` with Podman 3.4.2. The host was Linux x64 with ext4 and Python 3.12.3. Each case used a fresh fixture on IPv4 loopback. [Samba fixture](../../../docs/upstream-baseline.md#samba-fixture-and-observations)

Run the [ordinary disk replay](../README.md#pinned-go-smb2-suite-against-both-servers) with `--managed-revision fdcb697` and follow the [memory replay](../README.md#in-memory-hosts) with the same revision. The disk replay mounts `documents` and `media`, and the memory replay mounts `share` twice with the example guest account. Required-encryption disk runs use the two public `encrypted` examples and mount their single `share` twice. Samba uses the pinned client's `.github/smb.conf` and `.github/client_conf.json`, with `tmp` writable and `tmp2` read-only on the same disposable directory.

For the client-required signing profile set `conn.signing` in `client_conf.json` to `true`. For server-required signing use the managed host's `--require-signing` or Samba's `server signing = mandatory`, keeping the client at its ordinary setting. For required encryption use the managed memory host's `--require-encryption` or Samba's `server smb encrypt = required` with AES-128-CCM. Supply only the loopback endpoint and fixture settings in `client_conf.json`, then run `GOWORK=off GOTOOLCHAIN=go1.26.0 go test -count=1 -json -timeout=90s ./...` in the pinned Go client archive. List the memory share root before shutting the host down to check residue.
