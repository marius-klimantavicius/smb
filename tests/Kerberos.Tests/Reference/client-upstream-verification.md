# Pinned gokrb5 client verification

The managed Release runner was checked on Linux x64 with .NET SDK 10.0.114 and Docker 28.1.1 against gokrb5 v8.4.4 at `47cd2e7744531465a983bf457bac38e6ad8f4684`. MIT Kerberos reported 1.6.3 for the older image, 1.15.1-34.el7 for the default image and 1.16.1 for the latest image. The single-domain Samba AD fixture ran Ubuntu's Samba 4.19.5 package `2:4.19.5+dfsg-4ubuntu9.8`. [Fixture digests](../../../docs/upstream-baseline.md#fixture-identifiers-and-logs) · [Pinned client tests](https://github.com/jcmturner/gokrb5/tree/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/client)

## Reproduce

Pass the `v8` directory of the pinned Go checkout or archive. The MIT runner acquires two private FILE caches with `kinit` and `kvno`, then runs the managed tests. It uses published loopback ports, disposable containers and a private Docker network. The native tools take configuration and cache paths from `KRB5_CONFIG` and `KRB5CCNAME`. The short-ticket loop samples for 120 seconds.

```sh
tests/Kerberos.Tests/verify-pinned-client.sh /path/to/pinned/gokrb5/v8
```

For the single-domain checks, prepare a Samba AD image and pass its name to the runner. The Samba service uses a private temporary configuration and the managed runner derives keytabs from the fixture accounts' synthetic passwords. Each script deletes its fixture containers and network after the run.

```sh
docker build -t smb-client-ad-fixture - <<'DOCKERFILE'
FROM ubuntu@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    samba-ad-dc samba-ad-provision ldb-tools && rm -rf /var/lib/apt/lists/*
DOCKERFILE
tests/Kerberos.Tests/verify-pinned-client-ad.sh smb-client-ad-fixture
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
| `TestClient_SuccessfulLogin_AD` | Pass | Keytab login to Samba AD with FAST disabled issued a preauthentication challenge and then established the realm session. [Assertions](../ClientAdInteropTests.cs#L28) |
| `TestClient_SuccessfulLogin_AD_Without_PreAuth` | Partial | Keytab login with FAST disabled worked for the synthetic account with the directory's preauthentication exemption flag. Samba 4.19.5 still issued a challenge and the client retried it. The AD login without a challenge remains open. [Assertions](../ClientAdInteropTests.cs#L28) |
| `TestClient_GetServiceTicket_AD` | Pass | Compare the SPN and AES-256 session enctype. The service account keytab decrypts the ticket and the verified PAC identifies the `USER` logon domain. [Assertions](../ClientAdInteropTests.cs#L48) |
| `TestClient_GetServiceTicket_AD_TRUST_USER_DOMAIN` | Separate work | Two-domain AD trust has its own verification. |
| `TestClient_GetServiceTicket_AD_USER_DOMAIN` | Pass | Enable canonicalization and request RC4 with FAST disabled. Compare the SPN and verify the PAC effective name with the service account keytab. The upstream key-enctype assertion is commented out. [Assertions](../ClientAdInteropTests.cs#L61) |
| `TestClient_Login_DNSKDCs` | Partial | Keytab login with an empty realm list succeeded via SRV lookup and a private resolver. The OS resolver selection path from the upstream fixture remains unverified. [Assertions](../ClientInteropTests.cs#L289) |
| `TestClient_SuccessfulLogin_Keytab` | Pass | Establish a valid `TEST.GOKRB5` session on all three pinned MIT images over UDP with the upstream keytab. [Assertions](../ClientInteropTests.cs#L27) |
| `TestClient_SuccessfulLogin_Password` | Pass | Establish a valid `TEST.GOKRB5` session on all three pinned MIT images over UDP with the upstream fixture password. [Assertions](../ClientInteropTests.cs#L27) |
| `TestClient_SuccessfulLogin_TCPOnly` | Pass | Keytab login and a valid session on the default KDC with UDP preference limit 1. [Assertions](../ClientInteropTests.cs#L39) |
| `TestClient_ASExchange_TGSExchange_EncTypes_Keytab` | Pass | Login and service acquisition on latest for each of the six upstream profiles. Compare ticket realm and session enctype. The managed runner also verifies caller-supplied AS and TGS requests and acceptor SPNEGO. [Assertions](../KdcProfileTests.cs#L31) |
| `TestClient_ASExchange_TGSExchange_EncTypes_Password` | Pass | Repeat all six AS and TGS cases and acceptor checks with password credentials. [Assertions](../KdcProfileTests.cs#L31) |
| `TestClient_FailedLogin` | Pass | Reject the pinned wrong-password keytab with an authentication error and verify there is no session. [Assertions](../ClientInteropTests.cs#L43) |
| `TestClient_SuccessfulLogin_UserRequiringPreAuth` | Pass | Default MIT fixture returns preauthentication required for `testuser2` over UDP. The encrypted-timestamp retry succeeds. [Assertions](../ClientInteropTests.cs#L54) |
| `TestClient_SuccessfulLogin_UserRequiringPreAuth_TCPOnly` | Pass | Repeat the challenge and retry on default MIT over TCP. [Assertions](../ClientInteropTests.cs#L54) |
| `TestClient_NetworkTimeout` | Pass | Login against a bound, silent loopback endpoint fails after the per-endpoint timeout with both default UDP and TCP-only preference. [Assertions](../ClientInteropTests.cs#L229) |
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
