# Dependency and source inventory

All production projects target .NET 10. Smb.Server references Microsoft.Extensions.Logging and Microsoft.Extensions.Logging.Abstractions 10.0.0. Its SQLite consumer exposes an ILogger configurable through LoggerFactory. NuGet also resolves the Microsoft Extensions dependency injection, options and primitives packages. The managed test projects use xUnit v3, the Visual Studio test adapter, and the .NET Test SDK. Their versions are pinned in [the test build settings](../tests/Directory.Build.props) and each test project has its own NuGet lock file. Smb.Client references Smb.Authentication, Smb.Cryptography, Smb.Transport and Smb.Wire. Smb.Server references the same four libraries and Kerberos. Smb.Host references Smb.Server, and Kerberos can be built and consumed on its own. System.IO.Pipelines, System.Formats.Asn1 and the cryptographic providers come from .NET. The six pinned Kerberos encryption profiles use the same build.

The inventory covers the pinned go-smb-server, go-smb2 and gokrb5 v8 roots and every distinct module version printed by `go mod graph` from those roots with Go 1.26.0. The pinned commits are recorded in the upstream baseline. `go` and `toolchain` graph entries describe Go versions. [Upstream baseline](upstream-baseline.md) · [Go module graph reference](https://go.dev/ref/mod#go-mod-graph)

Each SHA-256 covers the ZIP bytes at the `Zip` path from `go mod download -json path@version`. Each license comes from `LICENSE` in that exact ZIP. The Go subrepositories also carry `PATENTS`. YAML v2 carries a separate MIT text in `LICENSE.libyaml` and Apache attribution in `NOTICE`, and YAML v3 collects both license texts in `LICENSE` with attribution in `NOTICE`. The gokrb5 `NOTICE` comes from the repository root at the pinned commit. The go-smb2 CMAC and CCM notices come from their source headers. [gokrb5 NOTICE](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/NOTICE) · [CMAC source](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/internal/crypto/cmac/cmac.go) · [CCM source](https://github.com/hirochachacha/go-smb2/blob/82da9adcf15307deb147fbe4a0732d0e0b657e2c/internal/crypto/ccm/util.go)

## Selected versions

The roots column includes each pinned module itself and the versions selected by `go list -m all` in each root. Graph-only selections occur in the module build list. Their packages were absent from the pinned build, test and example import sets checked with `go list -deps`, including the server's `integration` tests and Kerberos's `examples` build tag.

| Go module | Version | Roots | License | Reference or port use | Archive SHA-256 |
| --- | --- | --- | --- | --- | --- |
| `github.com/davecgh/go-spew` | `v1.1.1` | server, Kerberos | ISC | Go test assertion diagnostics. | `6b44a843951f371b7010c754ecc3cabefe815d5ced1c5b9409fb2d697e8a890d` |
| `github.com/geoffgarside/ber` | `v1.1.0` | server, client | BSD-3-Clause | SMB client SPNEGO, also reached by the server integration tests. The port uses System.Formats.Asn1. | `e0d31373601af95210ab2dd4ac9638fe71a93baa17447c6ca288e08b90d11901` |
| `github.com/gorilla/securecookie` | `v1.1.1` | server, Kerberos | BSD-3-Clause | Gorilla sessions cookie format, used by the Kerberos HTTP examples and tests. The managed Kerberos library implements the format. | `dd83a4230e11568159756bbea4d343c88df0cd1415bbbc7cd5badad6cd2ed903` |
| `github.com/gorilla/sessions` | `v1.2.1` | server, Kerberos | BSD-3-Clause | Kerberos HTTP examples and interoperability tests. The managed Kerberos library implements cookie sessions. | `2c6aeebfef8062537fd7778067e5e99d4c13f79ac63114e905c97040a6e6b523` |
| `github.com/hashicorp/go-uuid` | `v1.0.3` | server, Kerberos | MPL-2.0 | Kerberos identity formatting. The port uses 16 random bytes and a big-endian Guid to preserve the reference version and variant bits. | `5e9dc2bb3785d69a65d287a4b3fa7e9f583a127e41c6a2fd095ac862fed71dad` |
| `github.com/hirochachacha/go-smb2` | `v1.1.0` | server, client | BSD-2-Clause | Standalone client source and the Go server integration-test client. The CMAC and CCM files have separate BSD-3-Clause notices. | `ba6e7a391cc5dfea104dae7b3730c6333671f230853d5e0778972b9de1511f0b` |
| `github.com/jcmturner/aescts/v2` | `v2.0.0` | server, Kerberos | Apache-2.0 | Kerberos AES ciphertext stealing. The port implements the operation order over BCL AES. | `717a211ad4aac248cf33cadde73059c13f8e9462123a0ab2fed5c5e61f7739d7` |
| `github.com/jcmturner/dnsutils/v2` | `v2.0.0` | server, Kerberos | Apache-2.0 | Kerberos DNS SRV lookup and record ordering. | `f9188186b672e547cfaef66107aa62d65054c5d4f10d4dcd1ff157d6bf8c275d` |
| `github.com/jcmturner/gofork` | `v1.7.6` | server, Kerberos | BSD-3-Clause | Kerberos ASN.1 and PBKDF2. The port uses AsnReader, AsnWriter and Rfc2898DeriveBytes. | `b7e42a499d6be8dd07069c031f9291a5615aa0d59660c7e322cff585ce39e8a2` |
| `github.com/jcmturner/goidentity/v6` | `v6.0.1` | server, Kerberos | Apache-2.0 | Identity and context contract represented by KerberosCredentials and the HTTP integration. | `243e6fd6ea9f3094eea32c55febade6d8aaa1b563db655b0c5327940e4719beb` |
| `github.com/jcmturner/gokrb5/v8` | `v8.4.4` | server, Kerberos | Apache-2.0 | Standalone Kerberos source and the Go server Kerberos dependency. | `8e468a1161302cb12b6e3f16bf31cd3b093f57c14325e11b348df1472860e313` |
| `github.com/jcmturner/rpc/v2` | `v2.0.3` | server, Kerberos | Apache-2.0 | NDR and Microsoft PAC structures. | `90c595355e5e2c9dc1e1ae71a88491a04c34d8791180098da103217cbf5f5574` |
| `github.com/pmezard/go-difflib` | `v1.0.0` | server, Kerberos | BSD-3-Clause | Go test assertion diffs. | `de04cecc1a4b8d53e4357051026794bcbc54f2e6a260cfac508ce69d5d6457a0` |
| `github.com/sonroyaalmerol/go-smb-server` | `v0.2.1-0.20260715123731-d07dc723a292` | server | MIT | SMB server, wire, transport and host example source. | `fd3844ffb7b65c92490017a23fb6aa6cafe4f1fd3e83e22ce5c2ab6af208bbf0` |
| `github.com/stretchr/objx` | `v0.5.0` | server, Kerberos | MIT | Graph only. Testify mock support. | `1a00b3bb5ad41cb72634ace06b7eb7df857404d77a7cab4e401a7c729561fe4c` |
| `github.com/stretchr/testify` | `v1.8.1` | server, Kerberos | MIT | Kerberos Go test assertions. | `36f64e4f229f87672ef8de1c756648c4165e76abd034362517578397e824856c` |
| `github.com/yuin/goldmark` | `v1.4.13` | server, Kerberos | MIT | Graph only. Markdown tooling through x/tools. | `bb41a602b174345fda392c8ad83fcc93217c285c763699677630be90feb7a5e3` |
| `golang.org/x/crypto` | `v0.0.0-20200728195943-123391ffb6de` | client | BSD-3-Clause | Standalone SMB client cryptography, including MD4. | `ef5160c487dc5873bab654fd68c226a31aec5e281e45bbda9f42094f45206a44` |
| `golang.org/x/crypto` | `v0.54.0` | server | BSD-3-Clause | Server graph cryptography for NTLM and Kerberos, including MD4. | `ecf4030c1c6b55b897826b95f01d7416cf2785b4675b0f9ac218ddf754a03abb` |
| `golang.org/x/crypto` | `v0.6.0` | Kerberos | BSD-3-Clause | Standalone Kerberos cryptography, including MD4 and PBKDF2. | `81ca88af371cff5a84442ba28e23d8f42ccc1387c8fe152e55e87ba4af9e1ac7` |
| `golang.org/x/mod` | `v0.6.0-dev.0.20220419223038-86c51ed26bb4` | server, Kerberos | BSD-3-Clause | Graph only. Go module tooling. | `2b7471ed34a349f91055527c5328acd40e9aba006b644e51d40a8627efa76a92` |
| `golang.org/x/net` | `v0.0.0-20190404232315-eb5bcb51f2a3` | client | BSD-3-Clause | Graph only in the standalone client. Networking support in the x/crypto graph. | `3be13704bcdb3eb79a25459f6116bd627bc90589176a9c8495b58a38c320ec0f` |
| `golang.org/x/net` | `v0.56.0` | server | BSD-3-Clause | Kerberos HPACK dependency selected by the combined server graph. | `bbc975b3ec9cd86892cfc515badc125657e135c00162d0da5de33f6d07930464` |
| `golang.org/x/net` | `v0.7.0` | Kerberos | BSD-3-Clause | Standalone Kerberos HPACK decoding for the PAC claims compression tag. | `060552064526a90ac9b0bdce2ba0ab34592decc9428d1441c3c9722f853cd290` |
| `golang.org/x/sync` | `v0.0.0-20220722155255-886fb9371eb4` | server, Kerberos | BSD-3-Clause | Graph only. Synchronization utilities in the tooling graph. | `39d2431ae1db11be34b4012b719e7bcec1572006a122d44509da038a5b498ff1` |
| `golang.org/x/sys` | `v0.0.0-20190412213103-97732733099d` | client | BSD-3-Clause | Graph only. Platform calls in the x/crypto, x/net and tooling graphs. | `4c8da803e35ab98f8621b26998717976415c9ccd17ada7183933974be40c7edb` |
| `golang.org/x/sys` | `v0.47.0` | server | BSD-3-Clause | Graph only. Platform calls in the x/crypto, x/net and tooling graphs. | `cdac013ddced0262926ec29ffcda645da39670e61c7e5b761e572b6b1809bb1b` |
| `golang.org/x/sys` | `v0.5.0` | Kerberos | BSD-3-Clause | Graph only. Platform calls in the x/crypto, x/net and tooling graphs. | `cf47336ac1bf675fa6d6dd5ac5399b0143c513404c449fa3f3380a58123c7908` |
| `golang.org/x/term` | `v0.45.0` | server | BSD-3-Clause | Graph only. Terminal utilities in the x/crypto and x/net graphs. | `b3a3af689728b43012ae1b21482571a35c033c545e98e021606bd4fcf1f79108` |
| `golang.org/x/term` | `v0.5.0` | Kerberos | BSD-3-Clause | Graph only. Terminal utilities in the x/crypto and x/net graphs. | `7d89c49ab41306950128a0f4b7c67fb8e2d2f637ece8e024e6cf38d17a33193b` |
| `golang.org/x/text` | `v0.3.0` | client | BSD-3-Clause | Graph only. Text utilities in the x/net and x/crypto graphs. | `ea3068395503d3c7ef8ce16a286f75c8c93882c25a66c2aa6c8e2ad4da7a9ae0` |
| `golang.org/x/text` | `v0.40.0` | server | BSD-3-Clause | Graph only. Text utilities in the x/net and x/crypto graphs. | `07757384728d0f52dd85c1f3f163405e6396b2b0fb7eb7d6b610f2a711d69ee3` |
| `golang.org/x/text` | `v0.7.0` | Kerberos | BSD-3-Clause | Graph only. Text utilities in the x/net and x/crypto graphs. | `4d017493c58addadf3c753056b921b47ae386a4cfd10eab2d90ed1252c6ba0e4` |
| `golang.org/x/tools` | `v0.1.12` | server, Kerberos | BSD-3-Clause | Graph only. Tooling brought in by x/text. | `4b122e0e4703bc4014cb1cf8c014fcf93ea7d72f01da79499365346f54cbb851` |
| `golang.org/x/xerrors` | `v0.0.0-20190717185122-a985d3407aa7` | server, Kerberos | BSD-3-Clause | Graph only. Error helpers in the tooling graph. | `c4e9f063cfed546c90f00a9657deac4f915a8994f8cbe6dbd3f18e79eb8302cf` |
| `gopkg.in/check.v1` | `v0.0.0-20161208181325-20d25e280405` | server, Kerberos | BSD-2-Clause | Graph only. YAML dependencies’ Go test framework. | `4e1817f964ca34e545b81afda0325a5e89cf58de2e413d8207c0afddd0fdc15c` |
| `gopkg.in/yaml.v2` | `v2.2.2` | server, Kerberos | Apache-2.0 and MIT | Graph only. Testify v1.4.0 test assertion support. | `9e0e5492ee218d0b415a33648cdb32c2f544485ac4ebfa0589ebb53d1a841096` |
| `gopkg.in/yaml.v3` | `v3.0.1` | server, Kerberos | Apache-2.0 and MIT | Kerberos Go test assertion support. | `aab8fbc4e6300ea08e6afe1caea18a21c90c79f489f52c53e2f20431f1a9a015` |

## Versions required by graph edges

Each version below appears in at least one requirement graph and is selected by none of the roots. A version selected by one root can also appear as a superseded requirement in another root's graph. It appears once in the selected versions table.

| Go module | Version | Graphs | License | Archive SHA-256 |
| --- | --- | --- | --- | --- |
| `github.com/davecgh/go-spew` | `v1.1.0` | server, Kerberos | ISC | `0b5a691aeb8b6af31bd2bb640973ea7e8bf1ed9bc5889da220bf44dc06d9692c` |
| `github.com/hashicorp/go-uuid` | `v1.0.2` | server, Kerberos | MPL-2.0 | `30e419ebb4658e789be8ef1f5629faccc15d6571c6914a51afdcbaf74a5862b8` |
| `github.com/stretchr/objx` | `v0.1.0` | server, Kerberos | MIT | `1fa10dab404ed7fc8ed2a033f8784187d5df3513ced3841ce39e46d37850eb1d` |
| `github.com/stretchr/objx` | `v0.4.0` | server, Kerberos | MIT | `fb5c74373b4385e57e900b2a9ddec7ba1eda2c0d93fab4d307c15097dcaa0765` |
| `github.com/stretchr/testify` | `v1.4.0` | server, Kerberos | MIT | `0400c42ab95389bb4f4577bc09917a040a97f0f4251db2a54a7f6f5e65065b73` |
| `github.com/stretchr/testify` | `v1.7.1` | server, Kerberos | MIT | `d78938d7c60cb8cb6810f7fd5c2f7f7ff62091e483ca3610af69c3920011dc44` |
| `github.com/stretchr/testify` | `v1.8.0` | server, Kerberos | MIT | `d880adf449449120b459a2220f539c69648fd797ded5b745cf3add60ec84081e` |
| `golang.org/x/crypto` | `v0.0.0-20190308221718-c2843e01d9a2` | server, client, Kerberos | BSD-3-Clause | `46882ccda86aa64aa862fc64b7c6861318f03b18b834550be83d91b26acad6d4` |
| `golang.org/x/crypto` | `v0.0.0-20210921155107-089bfa567519` | server, Kerberos | BSD-3-Clause | `eb2426a7891915213cc5da1da7b6fc6e9e2cf253d518d8e169e038e287f414e3` |
| `golang.org/x/crypto` | `v0.53.0` | server | BSD-3-Clause | `90ef99675e16b3e5105a80d93007faaf5de989c21fa5a47339b5062e72320c9e` |
| `golang.org/x/net` | `v0.0.0-20190620200207-3b0461eec859` | server, Kerberos | BSD-3-Clause | `8b437b88ece68e61336150fbdd2a4c0e8d80f143bcdc86ce4ef047c4c93f3caa` |
| `golang.org/x/net` | `v0.0.0-20200114155413-6afb5195e5aa` | server, Kerberos | BSD-3-Clause | `5689664c71b462f33eefd26190de6e4dd23e446d2492d61da33c07ca07473f54` |
| `golang.org/x/net` | `v0.0.0-20210226172049-e18ecbb05110` | server, Kerberos | BSD-3-Clause | `17ae555c0bec70b583d84ec7a099db3fdc5b3b688cb2814f8c388d174e7ada15` |
| `golang.org/x/net` | `v0.0.0-20220722155237-a158d28d115b` | server, Kerberos | BSD-3-Clause | `1decf7a324a0916bc66304da1b68a834ce679379422de3a2855f3031f6dc39bd` |
| `golang.org/x/net` | `v0.6.0` | server, Kerberos | BSD-3-Clause | `7ff2f50b1f3a58833f867d1646421569a91d8c19a0999793c5af79b10c16b8b8` |
| `golang.org/x/sync` | `v0.0.0-20190423024810-112230192c58` | server, Kerberos | BSD-3-Clause | `dc105c2b4d6c7ab48e54946ce2f624e8d1f5d47270eff1e88fed06cc65f91fb4` |
| `golang.org/x/sys` | `v0.0.0-20190215142949-d0b11bdaac8a` | server, client, Kerberos | BSD-3-Clause | `d6bf74e7bc64e245a75dd666e62160a8446242b1cde4e66b2e5f93399950a97f` |
| `golang.org/x/sys` | `v0.0.0-20201119102817-f84b799fce68` | server, Kerberos | BSD-3-Clause | `2681eb52677683be3760258aafe13c91c1c83888442e9c6545334ae97a02b386` |
| `golang.org/x/sys` | `v0.0.0-20210615035016-665e8c7367d1` | server, Kerberos | BSD-3-Clause | `0d25c11d65a4ac84a6e2c3bd56a6afeb1da3923d2752a5aa59b7e99a94359fcb` |
| `golang.org/x/sys` | `v0.0.0-20220520151302-bc2c85ada10a` | server, Kerberos | BSD-3-Clause | `734caf189549ea9b85dd93f58e87e3f3bceaec72229449f5879c3c067a2ad60e` |
| `golang.org/x/sys` | `v0.0.0-20220722155257-8c9f86f7a55f` | server, Kerberos | BSD-3-Clause | `f4480597a942160a2aaeb761d41ee67f610287785c263f1df253a3e157c98594` |
| `golang.org/x/sys` | `v0.46.0` | server | BSD-3-Clause | `36dc83b6bc5884d260cdbd9d09e597b1eed64d15dfdc374ca6e31aef99d533d7` |
| `golang.org/x/term` | `v0.0.0-20201126162022-7de9c90e9dd1` | server, Kerberos | BSD-3-Clause | `475a86f11dd148b474ce405c5dbdd5f6bcae056c3e44e52445a45926dd69a552` |
| `golang.org/x/term` | `v0.0.0-20210927222741-03fcf44c2211` | server, Kerberos | BSD-3-Clause | `3adf713afa49fe26580ffe4adb1f4fb2f4921c945301aa5a9fb6d34031fa30cd` |
| `golang.org/x/term` | `v0.44.0` | server | BSD-3-Clause | `e420c6640012a697d806c2e865df26993c82a9ab1b16d286787cb77fc10062f7` |
| `golang.org/x/text` | `v0.3.3` | server, Kerberos | BSD-3-Clause | `8a896da346baf94ab4f24b0e396df0b79393c93aa05c50ef07cddd561a1ff8d7` |
| `golang.org/x/text` | `v0.3.7` | server, Kerberos | BSD-3-Clause | `e1a9115e61a38da8bdc893d0ba83b65f89cc1114f152a98eb572c5ea6551e8d4` |
| `golang.org/x/text` | `v0.38.0` | server | BSD-3-Clause | `be98266212ac63cdc78631ae0ff8f783e0f5e47d9b6094c11ffebe43fd0424b3` |
| `golang.org/x/tools` | `v0.0.0-20180917221912-90fa682c2a6e` | server, Kerberos | BSD-3-Clause | `6673fe06662fcbee5f246f12af8ed860328bf08fd016fd490987cd76acb1b4fe` |
| `golang.org/x/tools` | `v0.0.0-20191119224855-298f0cb1881e` | server, Kerberos | BSD-3-Clause | `092e06323d7a55880ee4387905ebf35a021fffdf2b7f72d80fb3c36e48668651` |
| `gopkg.in/yaml.v3` | `v3.0.0-20200313102051-9f266ea9e77c` | server, Kerberos | Apache-2.0 and MIT | `acf19ccb4fca983b234a39ef032faf9ab70e759680673bb3dff077e77fee20fe` |

## Distributed notices

Smb.Server embeds the dotcc translation of SQLite 3.54.0 under `Managed.Database` and the consumer API under `Smb.Server.Sqlite`. The SQLite engine is public domain. The server distributes the MIT notices for the dotcc runtime, the Krueger Systems consumer library and Microsoft Extensions.

The repository keeps upstream license and notice files under `notices/` and `src/Kerberos/Licenses/`. The Go standard-library texts cover the Go 1.22.2 DES tables and Unicode 15.0 simple lowercase ranges, and the Go 1.26.0 filepath and map behavior. The [Kerberos notice](../src/Kerberos/THIRD-PARTY-NOTICES.txt) records the SHA-256 of each Go 1.22.2 source table. The SMB projects and Kerberos carry attribution for the source each adapts. The stand-alone client and server use binary fixtures derived from their respective Go revisions. Interoperability tooling uses Go, Samba, MIT Kerberos, Podman and Windows evaluation guests outside the distributed managed libraries. [Go 1.22.2 license](https://github.com/golang/go/blob/go1.22.2/LICENSE) · [Go 1.26.0 license](https://github.com/golang/go/blob/go1.26.0/LICENSE) · [Kerberos fixture provenance](../tests/Kerberos.Tests/Reference/README.md)

`dotnet publish src/Smb.Host -c Release` includes the upstream license and notice texts under `licenses/` and the component attribution files beside the host, each with its project name. Those files accompany both the framework-dependent directory and the single-file executable.

Run `python3 tests/packaging/verify.py` with the .NET 10 SDK. The verifier seeds a fresh local feed with the locked Microsoft Extensions packages, restores from it, checks the seven library packages and runs three independent consumers. It also checks the two published host layouts byte for byte and runs each published host with `--help`. The single-file check uses the SDK's native apphost in a framework-dependent bundle so it can run offline. [Package verifier](../tests/packaging/verify.py)

The default configuration is Release. Repeat with `python3 tests/packaging/verify.py --configuration Debug` to verify the Debug dependency graph, host and consumers. Each run compares the DLL in each package byte for byte with that configuration’s build output.

The repository owner has deferred the license choice for the original C# contributions. The repository and NuGet packages leave that declaration open. Third-party files retain their recorded licenses and notices.
