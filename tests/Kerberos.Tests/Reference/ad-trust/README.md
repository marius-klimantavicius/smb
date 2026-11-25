# Two-domain Samba AD trust comparison

The [Windows AD fixture](windows.md) passed the upstream RC4 session-key assertion for both clients on disposable Server 2022 and Server 2025 overlays.

This fixture follows the keytab login, cross-domain HTTP ticket acquisition, session enctype and PAC identity assertions in `TestClient_GetServiceTicket_AD_TRUST_USER_DOMAIN`. It uses Go 1.22.2 and the pinned gokrb5 v8.4.4 source at `47cd2e7744531465a983bf457bac38e6ad8f4684`, and the managed Kerberos port at `7ee4f92` built with .NET SDK 10.0.114 and run on .NET 10.0.14. Both KDCs ran Samba 4.19.5-Ubuntu, package `2:4.19.5+dfsg-4ubuntu9.8`, on Ubuntu 24.04 Linux amd64. The container image includes `samba-ad-provision`, which the installed host packages lacked. [Upstream case](../upstream-tests.md#client)

Samba provisioned `HOME.TRUST.TEST` and `RESOURCE.TRUST.TEST` as separate forests and verified the connection and trust in both directions with `WERR_OK`. The forest trust advertised AES-128 and AES-256 (`0x18`). Each client used the exported home-domain keytab for `testuser1`. The HTTP service ran in the resource-domain container and used the exported keytab for `HTTP/host.resource.trust.test@RESOURCE.TRUST.TEST` to decrypt the ticket and verify the PAC server checksum. HTTP 204 required an authenticated `testuser1@HOME.TRUST.TEST` and PAC values matching effective name `testuser1`, logon domain `HOME` and the home Domain Users SID.

| Profile | Pinned gokrb5 | Managed client |
| --- | --- | --- |
| RC4-HMAC only, resource realm mapped as upstream | Keytab login passed. The home KDC returned `KDC_ERR_ETYPE_NOSUPP` (14) for `krbtgt/RESOURCE.TRUST.TEST`. | Same login success and TGS rejection. |
| AES-256 with SHA-1, resource realm mapped | Keytab login, session enctype 18, HTTP 204 and verified PAC passed. | Same four checks passed. |
| AES-256 with SHA-1, canonical service referral | Keytab login, session enctype 18, HTTP 204 and verified PAC passed. | Same four checks passed. |

Both AES profiles started with `krbtgt/HOME.TRUST.TEST@HOME.TRUST.TEST`. With the resource realm mapped, the clients asked the home KDC directly for `krbtgt/RESOURCE.TRUST.TEST`. With canonicalization and no resource realm mapping, the clients sent the HTTP SPN to the home KDC, which returned `krbtgt/RESOURCE.TRUST.TEST@HOME.TRUST.TEST` as a referral. In both profiles the clients then presented that TGT to the resource KDC and obtained `HTTP/host.resource.trust.test@RESOURCE.TRUST.TEST`. The upstream positive assertion for RC4 session enctype 23 remains open under the test trust's AES policy.

On Linux with a local Docker engine, Go and a native .NET 10 SDK, run this command from the repository root with the pinned checkout or archive.

```sh
tests/Kerberos.Tests/Reference/ad-trust/run.sh /path/to/pinned/gokrb5/v8
```

The runner builds an Ubuntu fixture image, provisions two fresh containers on an internal Docker network and allocates a temporary HTTP port. The DCs use their standard ports inside that network. The runner publishes no host ports and keeps DNS settings and generated credentials in the disposable containers. The probe requires the two AES profiles to pass and reports an agreed KDC enctype rejection for the RC4-only profile.
