# Upstream parity evidence

The reference runs below used Linux x86-64 and Go 1.26.0. Counts are named test results from `go test -count=1 -json ./...`. Packages with no test files do not contribute to the counts.

| Reference working directory | Git revision | Passed | Skipped | Conditions |
| --- | --- | ---: | ---: | --- |
| go-smb-server, repository root | `d07dc723a2926177b4bc20c806d95cb2c3b1c70a` | 38 | 0 | Default suite with local connections |
| go-smb2, repository root | `82da9adcf15307deb147fbe4a0732d0e0b657e2c` | 21 | 14 | Offline, no client_conf.json |
| go-smb2, repository root | Same | 35 | 0 | Samba 4.22.10, dialect 3.0, upstream test user and two shares |
| gokrb5, **v8/** inside the repository | `47cd2e7744531465a983bf457bac38e6ad8f4684` | 186 | 39 | `INTEGRATION=0 TESTAD=0 TESTPRIVILEGED=0`. Live KDC, AD, and privileged fixtures are separate gates. |

## Source integrity

These SHA-256 digests identify the ZIP bytes downloaded from the Go module proxy. Check `go mod download -json module@version` for the path of the local ZIP and the Go module content hash. License and attribution texts are in the repository's `notices` directory.

| Module | Version | SHA-256 of module ZIP |
| --- | --- | --- |
| github.com/sonroyaalmerol/go-smb-server | v0.2.1-0.20260715123731-d07dc723a292 | fd3844ffb7b65c92490017a23fb6aa6cafe4f1fd3e83e22ce5c2ab6af208bbf0 |
| github.com/hirochachacha/go-smb2 | v1.1.0 | ba6e7a391cc5dfea104dae7b3730c6333671f230853d5e0778972b9de1511f0b |
| github.com/jcmturner/gokrb5/v8 | v8.4.4 | 8e468a1161302cb12b6e3f16bf31cd3b093f57c14325e11b348df1472860e313 |

## Samba fixture and observations

The isolated Podman fixture used `docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2`, with Alpine packages `samba-server`, `samba-client`, and `samba-common-tools` at `4.22.10-r0`. Samba exposed two shares of one disposable directory owned by the fixture user. The first share, `tmp`, was writable and `tmp2` was read-only. The Go client used upstream's `.github/client_conf.json` with the transport endpoint replaced by the container's published loopback port.

For the reverse direction, the container ran the pinned Go `examples/localdisk` on its loopback interface with a fresh Linux directory exported as `example`. The Samba client authenticated as the upstream example's WORKGROUP guest. Check the returned data, the per-operation SMB status, and the resulting filesystem. A successful process exit can accompany failed SMB operations.

| Operation | Observed on the Go server |
| --- | --- |
| Put, get, list and delete a root-level file | The listed size was 33 bytes. The retrieved file matched byte for byte and the backend file was removed. |
| Create a fresh directory | Samba printed `NT_STATUS_OBJECT_NAME_COLLISION`. The directory existed afterward. |
| Write and read a file in a subdirectory | Upload and download returned the correct contents. The backend created a filename containing a literal backslash. Samba's wildcard listing returned `NT_STATUS_NO_SUCH_FILE`. |
| Enumerate shares with `smbclient -L` | Samba printed a table header and zero share names, including when the disk share was directly accessible. |

These observations apply to the pinned Go implementation on Linux. Each C# parity result needs its own recorded run.
