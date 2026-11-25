# GSS interface verification

gokrb5 v8.4.4 declares `MIC`, `VerifyMIC`, `Wrap` and `Unwrap` on `gssapi.Mechanism`. The pinned `SPNEGO` type exposes credential acquisition, context establishment, its OID and logging. In the managed package, interface calls to the four per-message operations on either SPNEGO role throw `NotSupportedException`. External mechanisms can implement these operations using the standalone `GssMicToken` and `GssWrapToken` helpers. The managed MIC calls take the detached message explicitly. [Go interface](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/gssapi/gssapi.go#L106-L115) · [Go SPNEGO](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/spnego/spnego.go#L18-L97) · [Managed interfaces](../../../src/Kerberos/GssContext.cs)

`IGssContextToken.Decode` dispatches to the receiver's format and returns a new token. The managed runner checks framed and bare initial tokens, response tokens, Kerberos AP-REQ, AP-REP and KRB-ERROR tokens, malformed DER, and mismatched token formats. A pinned Go probe framed the same AP-REP and KRB-ERROR fixtures with the Kerberos OID and token IDs, called `ContextToken.Unmarshal`, and observed `Failure` (2048) and `Unavailable` (65536) from `Verify`. The managed checks assert the same statuses and the attached protocol error for KRB-ERROR. The pinned MIC and integrity Wrap vector tests cover both directions and verification failures. [Context token tests](../SpnegoNegotiationTests.cs) · [MIC and Wrap tests](../GssMessageTokenTests.cs)

The independent NuGet consumer compiles context-only implementations of both interfaces and exercises the default exception paths. Its external per-message implementation uses the existing MIC and Wrap codecs with the pinned initiator vectors. It verifies successful dispatch and rejection of changed data, exercises an external token decoder, and checks that the three SPNEGO token IDs are available as compile-time constants with values `0100`, `0200` and `0300`. [Package consumer](../../packaging/KerberosConsumer.cs) · [Go token IDs](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/spnego/krb5Token.go#L23-L28)

Run from the pinned Go module directory with Go 1.22.2.

```sh
go doc ./gssapi Mechanism
go doc ./spnego SPNEGO
go doc ./spnego TOK_ID_KRB_AP_REQ
go test -count=1 ./gssapi ./spnego
```

Run from the managed repository root with .NET SDK 10.0.114.

```sh
dotnet run --project tests/Kerberos.Tests/Kerberos.Tests.csproj -c Release
python3 tests/packaging/verify.py
```
