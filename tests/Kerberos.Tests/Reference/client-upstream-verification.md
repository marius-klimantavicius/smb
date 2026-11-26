# Pinned gokrb5 client verification

The managed Release runner was checked on Linux x64 with .NET SDK 10.0.114 and Docker 28.1.1 against gokrb5 v8.4.4 at `47cd2e7744531465a983bf457bac38e6ad8f4684`. MIT Kerberos reported 1.6.3 for the older image, 1.15.1-34.el7 for the default image and 1.16.1 for the latest image. The single-domain Samba AD fixture ran Ubuntu's Samba 4.19.5 package `2:4.19.5+dfsg-4ubuntu9.8`. [Fixture digests](../../../docs/upstream-baseline.md#fixture-identifiers-and-logs) · [Pinned client tests](https://github.com/jcmturner/gokrb5/tree/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/client)

## Reproduce

Pass the `v8` directory of the pinned Go checkout or archive. The MIT runner acquires two private FILE caches with `kinit` and `kvno`, runs the Go exchange metadata and service-ticket renewal checks, and then runs the managed tests. It uses published loopback ports, disposable containers and a private Docker network. The native tools take configuration and cache paths from `KRB5_CONFIG` and `KRB5CCNAME`. The short-ticket loop samples for 120 seconds.

```sh
tests/Kerberos.Tests/verify-pinned-client.sh /path/to/pinned/gokrb5/v8
tests/Kerberos.Tests/verify-pinned-client-dns.sh /path/to/pinned/gokrb5/v8
```

The DNS runner launches both clients in a container on a private internal network with the pinned default MIT KDC. The client's `/etc/resolv.conf` points to a loopback DNS server for `TEST.GOKRB5`. Both clients use the pinned keytab and discover the KDC through the SRV record and the target's A record. The runner verifies both queries for each client. [Synthetic zone](client_dns_zone.go)

For the single-domain checks, prepare a Samba AD image and pass its name and the pinned Go module path to the runner. It provisions synthetic accounts in a temporary directory and verifies the exemption flag on `testuser3`. The Go test and managed client use the same exported account keytab. Each Docker runner deletes its fixture containers and network after the run.

```sh
docker build -t smb-client-ad-fixture - <<'DOCKERFILE'
FROM ubuntu@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    samba-ad-dc samba-ad-provision ldb-tools && rm -rf /var/lib/apt/lists/*
DOCKERFILE
tests/Kerberos.Tests/verify-pinned-client-ad.sh smb-client-ad-fixture /path/to/pinned/gokrb5/v8
```

The pinned AD test requires successful keytab login with FAST disabled. The TCP observer also checks the initial AS reply and any encrypted-timestamp retry. In Samba 4.19.5, both clients received `KRB-ERROR 25` on the first request for the exempt account and succeeded on retry. In the Windows Server 2022 AD DS lab (build 20348.587), both received `AS-REP` on the first request with an empty preauthentication list. The native run used private QCOW2 overlays of the existing lab's domain controller and member, a loopback TCP forward to the KDC, and one synthetic account. Only that account received the preauthentication exemption.

To repeat the native case, create a fresh `testuser3` with an AES-256 key in a disposable AD domain and apply `Set-ADAccountControl testuser3 -DoesNotRequirePreAuth $true`. The native run generated a keytab with `ktpass` using the account's principal, password and current `msDS-KeyVersionNumber`. The Go overlay supplies the fixture keytab, realm and TCP endpoint while preserving the test's FAST setting and login assertion. The Windows run substitutes the native realm for the hardcoded `USER.GOKRB5` in the client constructor.

```sh
python3 tests/Kerberos.Tests/verify-pinned-client-ad-login.py \
  /path/to/pinned/gokrb5/v8 127.0.0.1:PORT SILOLAB.TEST /path/to/testuser3.keytab --require-initial-reply
```

The four ungated pinned Go client tests also passed with Go 1.22.2. The managed offline command includes the five local assertions below, including the gated Go FILE construction case.

```sh
INTEGRATION=0 TESTAD=0 TESTPRIVILEGED=0 GOTOOLCHAIN=go1.22.2 \
go -C /path/to/pinned/gokrb5/v8 test -mod=readonly -count=1 -v \
  -run '^Test(Cache_addEntry_getEntry_remove_clear|Cache_JSON|AssumePreauthentication|Sessions_JSON)$' ./client
dotnet run --project tests/Kerberos.Tests --configuration Release
```

## Named outcomes

The runner's `PASS` lines identify successful managed assertions. The short-ticket run recorded eight refreshes and one timer across all 24 samples. The table records differences from the pinned Go cases. [Recorded output](../../../docs/interop/kerberos-client.txt)

| Pinned Go test | Outcome | Managed assertion and fixture |
| --- | --- | --- |
| `TestCache_addEntry_getEntry_remove_clear` | Pass | Concurrently obtain and read the ten cache entries. Check SPN, components, four times, enctype and key bytes per entry. Remove even entries and verify the odd entries are intact. Remove the remaining entries and check all ten misses and empty JSON. [Assertions](../ServiceCacheMetadataTests.cs#L121) |
| `TestCache_JSON` | Pass | Compare all bytes of cache JSON for the three pinned records, including times and order. [Assertions](../ServiceCacheMetadataTests.cs#L121) · [Expected JSON](service-cache-json-pinned.json) |
| `TestClient_SuccessfulLogin_AD` | Pass | Keytab login to Samba AD with FAST disabled issued a preauthentication challenge and then established the realm session. [Assertions](../ClientAdInteropTests.cs#L19) |
| `TestClient_SuccessfulLogin_AD_Without_PreAuth` | Pass | Go and managed keytab login with FAST disabled succeeded for the exempt account in both AD fixtures. Windows AD returned an initial `AS-REP`. Samba returned error 25 and accepted the timestamp retry. [Managed assertion](../ClientAdInteropTests.cs#L62) · [TCP observer](../verify-pinned-client-ad-login.py) |
| `TestClient_GetServiceTicket_AD` | Pass | Compare the SPN and AES-256 session enctype. The service account keytab decrypts the ticket and the verified PAC identifies the `USER` logon domain. [Assertions](../ClientAdInteropTests.cs#L29) |
| `TestClient_GetServiceTicket_AD_TRUST_USER_DOMAIN` | Pass on Windows trust | Both clients obtained the expected RC4 service session key and the resource acceptor verified the home identity. Both passed the AES comparison on Samba, whose home KDC rejected the RC4-only request. [Windows trust](ad-trust/windows.md) · [Samba trust](ad-trust/README.md) |
| `TestClient_GetServiceTicket_AD_USER_DOMAIN` | Pass | Enable canonicalization and request RC4 with FAST disabled. Compare the SPN and verify the PAC effective name with the service account keytab. The upstream key-enctype assertion is commented out. [Assertions](../ClientAdInteropTests.cs#L42) |
| `TestClient_Login_DNSKDCs` | Pass | The pinned Go test and managed keytab login discovered a real MIT KDC through the container's system resolver, with an empty realm list. The managed login established a valid realm session. [Managed assertion](../ClientInteropTests.cs#L301) · [DNS runner](../verify-pinned-client-dns.sh) |
| `TestClient_SuccessfulLogin_Keytab` | Pass | Establish a valid `TEST.GOKRB5` session on all three pinned MIT images over UDP with the upstream keytab. [Assertions](../ClientInteropTests.cs#L27) |
| `TestClient_SuccessfulLogin_Password` | Pass | Establish a valid `TEST.GOKRB5` session on all three pinned MIT images over UDP with the upstream fixture password. [Assertions](../ClientInteropTests.cs#L27) |
| `TestClient_SuccessfulLogin_TCPOnly` | Pass | Keytab login and a valid session on the default KDC with UDP preference limit 1. [Assertions](../ClientInteropTests.cs#L39) |
| `TestClient_ASExchange_TGSExchange_EncTypes_Keytab` | Pass | Login and service acquisition on latest for each of the six upstream profiles. Compare ticket realm and session enctype. The managed runner also verifies caller-supplied AS and TGS requests and acceptor SPNEGO. [Assertions](../KdcProfileTests.cs#L31) |
| `TestClient_ASExchange_TGSExchange_EncTypes_Password` | Pass | Repeat all six AS and TGS cases and acceptor checks with password credentials. [Assertions](../KdcProfileTests.cs#L31) |
| `TestClient_FailedLogin` | Pass | Reject the pinned wrong-password keytab with an authentication error and verify there is no session. [Assertions](../ClientInteropTests.cs#L43) |
| `TestClient_SuccessfulLogin_UserRequiringPreAuth` | Pass | Default MIT fixture returns preauthentication required for `testuser2` over UDP. The encrypted-timestamp retry succeeds. [Assertions](../ClientInteropTests.cs#L54) |
| `TestClient_SuccessfulLogin_UserRequiringPreAuth_TCPOnly` | Pass | Repeat the challenge and retry on default MIT over TCP. [Assertions](../ClientInteropTests.cs#L54) |
| `TestClient_NetworkTimeout` | Pass | A bound, silent endpoint produces the typed timeout error. Its sockets confirm UDP followed by TCP fallback in the default mode and only TCP in TCP-only mode. Linux observed one timeout at 199.692 ms across 30 trials with a 200 ms timer. Accelerated or delayed timer delivery does not alter the expected error. The assertion checks the failure and attempted transports directly. [Assertions](../ClientInteropTests.cs#L229) |
| `TestClient_NetworkTryNextKDC` | Pass | Two logins against the configured two-silent and one-working address list for each preference. SRV priority forces a separate silent-first attempt and confirms recovery against the real KDC. [Assertions](../ClientInteropTests.cs#L250) |
| `TestClient_GetServiceTicket` | Pass | Default KDC returns the expected SPN and AES-256. Repeated ticket cipher and key bytes are identical. [Assertions](../ClientInteropTests.cs#L71) |
| `TestClient_GetServiceTicket_CanonicalizeTrue` | Pass | Repeat the same assertions with canonicalization enabled. [Assertions](../ClientInteropTests.cs#L71) |
| `TestClient_GetServiceTicket_InvalidSPN` | Pass | Request the literal upstream `host.test.gokrb5` SPN. Require KDC error 7 and `KDC_ERR_S_PRINCIPAL_UNKNOWN` in its message. [Assertions](../ClientInteropTests.cs#L82) |
| `TestClient_GetServiceTicket_OlderKDC` | Pass | The older MIT 1.6.3 UDP KDC returns the exact SPN and an AES-256 session key. [Assertions](../ClientInteropTests.cs#L92) |
| `TestMultiThreadedClientUse` | Pass | Five concurrent keytab logins on one client. Five parallel requests to the pinned Apache page return 401 before adding Negotiate and 200 afterward. [Assertions](../ClientInteropTests.cs#L99) |
| `TestNewFromCCache` | Pass | Decode the upstream FILE bytes, construct a client and pass configuration validation using the cached session. [Assertions](../ClientConfigurationTests.cs#L49) |
| `TestClient_GetServiceTicket_Trusted_Resource_Domain` | Pass | Home and resource MIT containers return the resource SPN, realm and AES-256 key. The resource keytab accepts the context for the home identity. [Assertions](../ClientLifecycleTests.cs#L7) |
| `TestGetServiceTicketFromCCacheTGT` | Pass | Native `kinit` cache starts with a TGT and no service ticket. Verify SPN, AES-256 and repeated ticket and key bytes. Apache returns 200. [Assertions](../ClientInteropTests.cs#L184) |
| `TestGetServiceTicketFromCCacheWithoutKDC` | Pass | Native `kvno` cache starts with the service ticket. No KDC is configured, any KDC call fails the test and Apache returns 200. [Assertions](../ClientInteropTests.cs#L197) |
| `TestClient_ChangePasswd` | Pass | Change a disposable principal's password with keytab credentials in an independent MIT container. Restore it with password credentials and log in using the original password. [Assertions](../ClientInteropTests.cs#L210) |
| `TestClient_Destroy` | Pass | Dispose after real service acquisition and TGT renewal on a six-second TGT. Verify zero further renewals and failed configuration validation. The offline cancellation test also verifies that disposal releases an in-flight login. [Assertions](../ClientLifecycleTests.cs#L96) |
| `TestAssumePreauthentication` | Pass | Verify both settings values and the exact configuration JSON. [Assertions](../ClientConfigurationTests.cs#L83) |
| `TestMultiThreadedClientSession` | Pass | Ten shared-client TGT and session-time lookups run with a real TGS renewal in flight. Check the TGT principal, realm and times and require successful renewal. [Assertions](../ClientLifecycleTests.cs#L96) |
| `TestClient_AutoRenew_Goroutine` | Pass | At all 24 five-second samples the TGT remains valid and the issued service and AES-256 context match. The managed client reuses one timer and the sampled TGT expiration advances. [Assertions](../ClientLifecycleTests.cs#L39) |
| `TestSessions_JSON` | Pass | Populate three realm sessions through AS and TGS exchanges and compare exact JSON in the managed client report. [Assertions](../ClientDiagnosticsTests.cs#L158) · [Expected JSON](client-sessions-pinned.txt) |

The managed client now reports an unconfigured result from `TryValidateConfiguration` after disposal clears its credentials and sessions. The MIT tests set `noaddresses = true` where traffic crosses loopback port translation. The timer and renewal observations check managed scheduling through the client and transport.

## Ordinary service-ticket renewal

On the pinned MIT 1.16.1 KDC, the Go and managed clients reused a valid service ticket. Renewal of that ticket returned KDC error 31 (`KRB_AP_ERR_BAD_INTEGRITY`) and left the expired entry in the cache. Go returned the original ticket and key with a false cache hit, and .NET returned null. Both clients acquired a replacement with the still-valid TGT on the next service lookup and reused it locally. The logging parity change in `71dbd22` removed the error log that the earlier managed assertion read. The managed test now advances its client clock to the ticket expiration and renewal deadline and observes the KDC error through the test transport. [Go oracle](client_service_renewal_oracle.go) · [Managed assertions](../KdcProfileTests.cs)

Both clients choose authenticator key usage 11 for a service ticket, including when they send the ticket in `PA-TGS-REQ`. MIT 1.16.1 decrypts the embedded authenticator with key usage 7. A Go control sent the same renewal with usage 7, received a TGS reply with a later expiration, and verified that the public cache lookup returned the renewed ticket. [Go AP-REQ implementation](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/messages/APReq.go#L86) · [MIT authenticator decryption](https://github.com/krb5/krb5/blob/krb5-1.16.1-final/src/lib/krb5/krb/rd_req_dec.c#L775)

### What a caller sees across the client lifetime

On Linux, gokrb5 v8.4.4 with Go 1.22.2 and the Release C# client at `952b291` used the same disposable MIT KDC and fixture principal. Each client printed its diagnostics after construction, after password login, and after requesting `HTTP/host.test.gokrb5` twice. Both reported the same identity and cache counts.

| Observation | Identity’s `Authenticated` field | TGT sessions | Cached service tickets |
| --- | --- | ---: | ---: |
| Before login | `false` | 0 | 0 |
| After successful login | `false` | 1 | 0 |
| After both service requests | `false` | 1 | 1 |

After Go’s `Destroy`, the configuration check returned `client does not have a username`. Calling `Print` succeeded and reported an empty username and empty caches. After C#’s `Dispose`, `TryValidateConfiguration` returned `client has neither a keytab nor a password set and no session`, and `Print` threw `ObjectDisposedException`. The named upstream test checks that the client becomes unconfigured. These additional observations establish a separate post-disposal API difference.
