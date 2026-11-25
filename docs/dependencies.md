# Dependency and source inventory

All production projects target the .NET 10 base class library. Smb.Client depends on Smb.Authentication, Smb.Cryptography, Smb.Transport and Smb.Wire. Smb.Server depends on those same four libraries and Kerberos. Smb.Host references Smb.Server. Kerberos can be built and consumed on its own. The production and test projects use zero external NuGet packages. System.IO.Pipelines, System.Formats.Asn1 and the cryptographic providers come from the .NET runtime. No feature flag or additional crypto provider is needed for the six pinned Kerberos encryption profiles.

The three source repositories, commit IDs and archive digests appear in [the upstream baseline](upstream-baseline.md). The table below records additional modules used by the Go sources, examples or fixtures. Each digest covers the ZIP bytes reported by `go mod download -json module@version`. The versions are those selected by each module's own dependency graph. The server's tagged integration tests also use the pinned Go client.

| Upstream module | Version | License | Use in reference and correspondence in the port | Archive SHA-256 |
| --- | --- | --- | --- | --- |
| `github.com/geoffgarside/ber` | `v1.1.0` | BSD-3-Clause | SMB client SPNEGO. Managed readers use System.Formats.Asn1. | `e0d31373601af95210ab2dd4ac9638fe71a93baa17447c6ca288e08b90d11901` |
| `github.com/jcmturner/gofork` | `v1.7.6` | BSD-3-Clause | Kerberos ASN.1 and PBKDF2. Managed implementations use AsnReader, AsnWriter and Rfc2898DeriveBytes. | `b7e42a499d6be8dd07069c031f9291a5615aa0d59660c7e322cff585ce39e8a2` |
| `github.com/jcmturner/goidentity/v6` | `v6.0.1` | Apache-2.0 | Kerberos identity and context contract, represented by KerberosCredentials and the HTTP integration. | `243e6fd6ea9f3094eea32c55febade6d8aaa1b563db655b0c5327940e4719beb` |
| `github.com/hashicorp/go-uuid` | `v1.0.3` | MPL-2.0 | Reference-only identity formatting. Managed code formats 16 random bytes through a big-endian Guid, preserving the version and variant bits supplied by the random source. | `5e9dc2bb3785d69a65d287a4b3fa7e9f583a127e41c6a2fd095ac862fed71dad` |
| `github.com/jcmturner/aescts/v2` | `v2.0.0` | Apache-2.0 | Kerberos AES ciphertext stealing, implemented over BCL AES. | `717a211ad4aac248cf33cadde73059c13f8e9462123a0ab2fed5c5e61f7739d7` |
| `github.com/jcmturner/dnsutils/v2` | `v2.0.0` | Apache-2.0 | Kerberos DNS SRV lookup and record ordering. | `f9188186b672e547cfaef66107aa62d65054c5d4f10d4dcd1ff157d6bf8c275d` |
| `github.com/jcmturner/rpc/v2` | `v2.0.3` | Apache-2.0 | NDR and Microsoft PAC structures. | `90c595355e5e2c9dc1e1ae71a88491a04c34d8791180098da103217cbf5f5574` |
| `golang.org/x/crypto` | `v0.0.0-20200728195943-123391ffb6de` | BSD-3-Clause | Standalone Go SMB client version, including MD4. | `ef5160c487dc5873bab654fd68c226a31aec5e281e45bbda9f42094f45206a44` |
| `golang.org/x/crypto` | `v0.6.0` | BSD-3-Clause | Standalone Go Kerberos version, including MD4 and PBKDF2. | `81ca88af371cff5a84442ba28e23d8f42ccc1387c8fe152e55e87ba4af9e1ac7` |
| `golang.org/x/crypto` | `v0.54.0` | BSD-3-Clause | Version selected by the combined Go server graph. | `ecf4030c1c6b55b897826b95f01d7416cf2785b4675b0f9ac218ddf754a03abb` |
| `golang.org/x/net` | `v0.7.0` | BSD-3-Clause | Standalone Kerberos dependencies, including HPACK decoding for the PAC claims compression tag. | `060552064526a90ac9b0bdce2ba0ab34592decc9428d1441c3c9722f853cd290` |
| `golang.org/x/net` | `v0.56.0` | BSD-3-Clause | Version selected by the combined Go server graph. | `bbc975b3ec9cd86892cfc515badc125657e135c00162d0da5de33f6d07930464` |
| `github.com/gorilla/sessions` | `v1.2.1` | BSD-3-Clause | Kerberos HTTP example session store and interoperability fixture. | `2c6aeebfef8062537fd7778067e5e99d4c13f79ac63114e905c97040a6e6b523` |
| `github.com/gorilla/securecookie` | `v1.1.1` | BSD-3-Clause | Authenticated HTTP cookie format used by Gorilla sessions. | `dd83a4230e11568159756bbea4d343c88df0cd1415bbbc7cd5badad6cd2ed903` |
| `github.com/stretchr/testify` | `v1.8.1` | MIT | Go test assertions only. | `36f64e4f229f87672ef8de1c756648c4165e76abd034362517578397e824856c` |
| `github.com/davecgh/go-spew` | `v1.1.1` | ISC | Go test assertion diagnostics only. | `6b44a843951f371b7010c754ecc3cabefe815d5ced1c5b9409fb2d697e8a890d` |
| `github.com/pmezard/go-difflib` | `v1.0.0` | BSD-3-Clause | Go test assertion diffs only. | `de04cecc1a4b8d53e4357051026794bcbc54f2e6a260cfac508ce69d5d6457a0` |
| `gopkg.in/yaml.v3` | `v3.0.1` | MIT and Apache-2.0 | Go test assertion support only. | `aab8fbc4e6300ea08e6afe1caea18a21c90c79f489f52c53e2f20431f1a9a015` |

The repository keeps upstream notices under `notices/` and beside the relevant projects. Kerberos includes additional dependency license texts under `src/Kerberos/Licenses/`. The stand-alone client and server use SMB binary fixtures derived from their respective Go revisions. The Kerberos reference fixture README records the origin of its vectors. Interoperability tooling uses Go, Samba, MIT Kerberos, Podman and Windows evaluation guests outside the distributed managed libraries. [Kerberos fixture provenance](../tests/Kerberos.Tests/Reference/README.md)

Run `python3 tests/packaging/verify.py` with the .NET 10 SDK to restore using the lock files, build the solution, inspect all seven package dependency lists and license entries, and run three independent package consumers against a temporary local feed. The server consumer opens and cleanly shuts down a loopback listener.
