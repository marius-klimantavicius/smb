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

## Invalid flag on a postdated service ticket

The pinned `kdc-latest` image runs MIT krb5 1.16.1. It issued both initial tickets directly for `HTTP/host.test.gokrb5@TEST.GOKRB5` to `testuser1@TEST.GOKRB5`. The `-S` option selects the HTTP service in the AS exchange and `-s` requests postdating. [Pinned image digest](../../../docs/upstream-baseline.md#fixture-identifiers-and-logs) [MIT kinit documentation](https://web.mit.edu/kerberos/www/krb5-latest/doc/user/user_commands/kinit.html)

| Request | `klist -f` | Flags in the decrypted ticket | Managed `KerberosService.Verify` | Pinned Go `service.VerifyAPREQ` |
| --- | --- | --- | --- | --- |
| Ordinary | `RI` | `0x00c10000` Renewable, Initial, EncPARep | Accepted | Accepted |
| Postdated by ten seconds | `DdiRI` | `0x07c10000` MayPostDate, PostDated, Invalid, Renewable, Initial, EncPARep | `TicketNotYetValid` (33) | `KRB_AP_ERR_TKT_NYV` (33) |

The probes used .NET SDK 10.0.114 and Go 1.22.2. Both verified after the postdated ticket's encoded start and before expiration, with fresh authenticators and PAC decoding disabled. The pinned Go probe checked the flags and times in the encrypted ticket body after decryption and required a `messages.KRBError` with code 33. The managed probe checked the same code on `KerberosException`. The AP-REQ contained the exact service ticket bytes from the MIT FILE cache.

In a disposable container of the pinned image with its KDC running and a private output directory mounted at `/fixture`, run the following commands.

```sh
kadmin.local -q 'ktadd -norandkey -k /tmp/user.keytab testuser1'
kadmin.local -q 'ktadd -norandkey -k /fixture/service.keytab HTTP/host.test.gokrb5'
service=HTTP/host.test.gokrb5@TEST.GOKRB5
client=testuser1@TEST.GOKRB5
kinit -k -t /tmp/user.keytab -A -F -S "$service" -c FILE:/fixture/ordinary.ccache "$client"
kinit -k -t /tmp/user.keytab -A -F -s 10s -S "$service" -c FILE:/fixture/postdated.ccache "$client"
klist -f -c FILE:/fixture/ordinary.ccache
klist -f -c FILE:/fixture/postdated.ccache
```

Run this in a .NET 10 console project referencing `src/Kerberos/Kerberos.csproj`, with the output directory as its argument. Wait until the postdated start time shown by `klist` has passed. The public client APIs build the authenticator and AP-REQ around each issued ticket.

```csharp
using Smb.Kerberos;

string work = args.Single();
var verifier = new KerberosService(Keytab.Load(Path.Combine(work, "service.keytab")),
    new() { DecodePac = false, ClientAddress = System.Net.IPAddress.Loopback });
foreach (var (name, flags) in new[] { ("ordinary", 0x00c10000u), ("postdated", 0x07c10000u) })
{
    var entry = CredentialCache.Load(Path.Combine(work, name + ".ccache")).GetEntries().Single();
    var now = DateTimeOffset.UtcNow;
    if (entry.Flags.Value != flags || now <= entry.StartTime || now >= entry.EndTime)
        throw new InvalidOperationException($"Unexpected flags or verification time for {name}.");
    var authenticator = KerberosAuthenticator.Create(entry.Client.Realm, entry.Client.Principal);
    byte[] wire = ApplicationRequest.Create(Ticket.Decode(entry.Ticket), entry.SessionKey, authenticator).Encode();
    var request = ApplicationRequest.Decode(wire);
    if (!request.Ticket.Encode().AsSpan().SequenceEqual(entry.Ticket))
        throw new InvalidOperationException("AP-REQ changed the issued ticket bytes.");
    try
    {
        var accepted = verifier.Verify(request);
        if (name != "ordinary" || accepted.Username != "testuser1" || accepted.Realm != "TEST.GOKRB5" ||
            accepted.Ticket?.Flags.Value != flags)
            throw new InvalidOperationException($"Unexpected acceptance of {name}.");
    }
    catch (KerberosException error) when (name == "postdated" && error.Code == KerberosErrorCode.TicketNotYetValid)
    {
        Console.WriteLine($"{name} rejected with {error.Code} ({(int)error.Code})");
    }
    File.WriteAllBytes(Path.Combine(work, name + ".apreq"), wire);
}
```

Build the existing service metadata oracle from the pinned Go module. Run it with `"$work/service.keytab" 127.0.0.1:0` and feed each `.apreq` file to standard input promptly after generation. The ordinary request produces accepted metadata. The postdated request exits with `KRB Error: (33) KRB_AP_ERR_TKT_NYV`. [Go oracle](service_metadata_oracle.go) [Build instructions](README.md)
