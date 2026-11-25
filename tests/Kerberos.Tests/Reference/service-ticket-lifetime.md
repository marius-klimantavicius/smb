# Service ticket start-time verification

At gokrb5 v8.4.4, commit `47cd2e7744531465a983bf457bac38e6ad8f4684`, `Ticket.Valid` compares the decoded `StartTime` with the verifier clock. An omitted field decodes to Go zero time. `APReq.Verify` calls `Ticket.Valid` before checking the address, decrypting the authenticator, matching the client principal, and checking authenticator skew. [Ticket.Valid](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/messages/Ticket.go#L248-L262) [APReq.Verify](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/messages/APReq.go#L157-L198)

The live comparison used an isolated MIT krb5 1.20.1 realm with freshly issued HTTP service tickets and a one-second skew allowance. Each ordinary AP-REQ was verified with the clock two seconds before the explicit start or, when omitted, the ticket authentication time.

| Encrypted ticket start time | Pinned Go `APReq.Verify` | Managed `KerberosService.Verify` |
| --- | --- | --- |
| Omitted | `KRB_AP_ERR_SKEW` (37) | `ClockSkew` (37) |
| Explicit future start | `KRB_AP_ERR_TKT_NYV` (33) | `TicketNotYetValid` (33) |

The Go probe acquired the first service ticket immediately after login and the second service ticket more than a second after login. It used Go 1.26.0 with `GODEBUG=asynctimerchan=0` and advanced the clock in `testing/synctest` before calling the pinned verifier. Both ordinary requests also verified successfully at their authenticator times.

The managed test reads the optional field from the decrypted, KDC-issued ticket. With an injected service clock, it checks the premature error above, forward authenticator skew, and expiration. With both clocks set to the same premature instant, it checks `TicketNotYetValid` for either ticket form. The service checks the authentication-time lower bound for an omitted start after authenticator skew validation and before replay registration. [Managed live check](../KerberosServiceTests.cs) [Service verifier](../../../src/Kerberos/KerberosService.cs)

The managed Release runner passed offline and against the disposable realm. For the live rerun, use the environment described in the [fixture README](README.md) and include a `KERBEROS_TEST_CCACHE` obtained with `kinit` at least one second before the managed run. A fresh login and immediate TGS request can produce an omitted start in MIT krb5. The older cached TGT permits a later TGS request to produce an explicit start. The runner reports the start encoding it observed for each exchange.
