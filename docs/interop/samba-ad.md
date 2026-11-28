# Samba AD Kerberos integration

On 2026-11-25, the Release build from Git commit `30be1c65e99e1736c27d71ae33d2b01035f765ba` passed against a freshly provisioned Samba AD domain controller on Linux x86-64. The run used .NET SDK `10.0.114`, Ubuntu Samba package `2:4.19.5+dfsg-4ubuntu9.8`, and MIT Kerberos package `1.20.1-6ubuntu2.10`.

The AS reply, TGS reply, managed service acceptor, and MIT credential cache agreed on the client identity `phase2user@ADPHASE2.TEST`. The TGT was `krbtgt/ADPHASE2.TEST@ADPHASE2.TEST`. The application used `HTTP/web.adphase2.test@ADPHASE2.TEST`, backed by the separate `phase2http` account and its service keytab.

| Negotiated encryption type | Password | Client keytab |
| --- | --- | --- |
| AS encrypted timestamp | AES-256 CTS HMAC-SHA1-96 (18) | AES-256 CTS HMAC-SHA1-96 (18) |
| AS reply encrypted part | AES-256 CTS HMAC-SHA1-96 (18) | AES-256 CTS HMAC-SHA1-96 (18) |
| TGT encrypted part | AES-256 CTS HMAC-SHA1-96 (18) | AES-256 CTS HMAC-SHA1-96 (18) |
| TGT session key, observed from the TGS reply encrypted part | AES-256 CTS HMAC-SHA1-96 (18) | AES-256 CTS HMAC-SHA1-96 (18) |
| HTTP service ticket encrypted part | RC4-HMAC (23) | RC4-HMAC (23) |
| HTTP service session key | AES-256 CTS HMAC-SHA1-96 (18) | AES-256 CTS HMAC-SHA1-96 (18) |

- The phase 2 live test passed `LoginAsync` with both credential types. The managed service verified SPNEGO using its own keytab and checked the PAC. The loopback HTTP service returned 200 and the expected identity after Negotiate. The session-backed GET, POST, HEAD, and fresh form POST also passed. [Live suite](../../tests/Kerberos.Tests/KerberosLiveTests.cs) · [HTTP assertions](../../tests/Kerberos.Tests/KerberosHttpTests.cs#L155)
- The probe ran the public `AsExchangeAsync` and `TgsExchangeAsync` calls with both credential types. A fresh `VerifyAsReply` client with no KDC endpoint or DNS discovery validated the effective AS request and reply and had no session afterward. SPNEGO acceptance checked the authenticated identity and matching session keys in memory. [Probe](samba-ad-probe.cs)
- MIT `kinit` and `kvno -k` passed on the same controller for both credential types. `klist -e` showed the same TGT and service ticket enctypes and session key enctypes as the managed client. The RC4 ticket therefore also occurred with the independent client under the default configuration of this fixture’s service account.

## Reproduce

The same runner passed on a fresh Samba 4.19.5 domain at `811bb8e`, after integration of top-level realm and domain-map presence, all five nested address and endpoint lists, and bulk flag edits. Both the password and client-keytab paths completed AS and TGS exchanges, offline AS reply verification, and SPNEGO service acceptance with PAC verification.

From the repository root, run this command on Linux with Docker, the .NET 10 SDK, and access to the base image’s Ubuntu package mirrors.

```sh
bash docs/interop/run-samba-ad.sh 30be1c6
```

The runner defaults to the cached Linux/amd64 image `dotcc-libsmb2-samba:4.19.5` at image ID `sha256:a54b901bd8f56f1afdd3d845e9cef3df08d743fd541d92478a0b8f083878797c`. Set `SAMBA_AD_IMAGE` to use a different local Ubuntu image. The cached image needed the AD schema and DC packages, so the runner installs them and the MIT tools inside the container and prints the versions it receives. It builds from a Git archive of the supplied commit and runs the existing tests plus the probe. [Runner](run-samba-ad.sh)

Each run creates a new domain on a dedicated Docker network and publishes only Kerberos TCP on an ephemeral loopback port. The domain and MIT caches live in container tmpfs. The managed processes use credential files in a private temporary directory. The runner removes the temporary directory, container, and network on exit. The output records test results, identities, and enctypes.
