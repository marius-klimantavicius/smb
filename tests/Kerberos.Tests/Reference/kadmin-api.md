# gokrb5 v8.4.4 kadmin API audit

At commit `47cd2e7744531465a983bf457bac38e6ad8f4684`, the three production files in `kadmin` export 3 types, 14 fields, 4 receiver methods, 1 package function, and **zero constants**. The request version literal is `0xff80` and the reply version is `1`. The Go constant spelled `verisonHex` is private. [Package source][package] · [Framing and version checks][framing]

## Symbol mapping

| Pinned Go symbol | Current standalone .NET equivalent | Evidence or gap |
| --- | --- | --- |
| `ChangePasswdData` · `NewPasswd`, `TargName`, `TargRealm` · `Marshal()` | `PasswordChangeData` · `NewPassword`, `Target`, `Realm` · `Encode()` | Required password octets and independently optional target principal and realm. The managed fixture compares all bytes. [Go][data-go] · [.NET][data-cs] · [Go test][data-test] · [.NET test][data-test-cs] |
| `Request` · `APREQ`, `KRBPriv` · `Marshal()` | `PasswordChangeRequest` · `Application`, `PrivateMessage` · `Encode()` | The managed test decodes and re-encodes the complete Go request byte for byte. Both writers use unsigned 16-bit big-endian total length, version, and AP-REQ length. Go reports distinct AP-REQ and total-size errors and can return partial bytes with the error. Managed checked conversion throws `OverflowException`. [Go][framing] · [.NET][request-cs] · [.NET test][request-test-cs] |
| `ChangePasswdMsg(cname, realm, password, tkt, sessionKey)` | Internal `PasswordChangeRequest.Create`, called by `KerberosClient.ChangePasswordAsync` | **Public factory missing.** Go lets an offline caller supply a ticket and session key and returns both the assembled request and fresh reply subkey. The managed client acquires the ticket, sends the request, and clears the subkey. Its optional live test covers changing and restoring a password. [Go][factory-go] · [.NET helper][factory-cs] · [.NET client][client-cs] · [Go integration test][client-test-go] · [.NET integration test][live-test] |
| `Reply` · `MessageLength`, `Version`, `APREPLength` · `Unmarshal(b)` | `PasswordChangeReply` · `MessageLength`, `Version`, `APREPLength` · `Decode(encoded)` | Both expose the three received header values. The upstream reply fixture yields `236`, `1`, and `140`. [Go][reply-go] · [.NET][reply-cs] · [Go test][reply-test] · [.NET test][reply-test-cs] |
| `Reply.APREP`, `KRBPriv`, `KRBError`, `IsKRBError` | `Application`, `PrivateMessage`, `Error`, and the predicate `Error is not null` | A nonzero AP-REP length selects AP-REP plus KRB-PRIV. Zero selects KRB-ERROR. The managed fixtures cover both paths. [Go][reply-go] · [.NET][reply-cs] · [.NET test][reply-test-cs] |
| `Reply.ResultCode`, `Result` · `Decrypt(key)` | `PasswordChangeResult.Status` (ushort-backed), `MessageBytes`, `Message` · `PasswordChangeReply.ReadResult(key)` | Go sets fields on the receiver and retains the decrypted private body. .NET returns a result value with the original message octets and a UTF-8 text view after authenticated KRB-PRIV decryption. [Go][decrypt-go] · [.NET result][result-cs] · [.NET decryption][decrypt-cs] |

## Password-status constants

All eight exported constants are declared by Go's `client` package. The .NET enum assigns the same values. The managed integration test asserts `Success`. The offline comparison below exercised all eight. [Go declarations][statuses-go] · [.NET declarations][statuses-cs] · [Integration assertions][live-test]

| Go constant in `client` | Value | `PasswordChangeStatus` member |
| --- | ---: | --- |
| `KRB5_KPASSWD_SUCCESS` | 0 | `Success` |
| `KRB5_KPASSWD_MALFORMED` | 1 | `Malformed` |
| `KRB5_KPASSWD_HARDERROR` | 2 | `HardError` |
| `KRB5_KPASSWD_AUTHERROR` | 3 | `AuthenticationError` |
| `KRB5_KPASSWD_SOFTERROR` | 4 | `SoftError` |
| `KRB5_KPASSWD_ACCESSDENIED` | 5 | `AccessDenied` |
| `KRB5_KPASSWD_BAD_VERSION` | 6 | `BadVersion` |
| `KRB5_KPASSWD_INITIAL_FLAG_NEEDED` | 7 | `InitialTicketRequired` |

## Implementation gaps and offline evidence

- **Request factory inputs and subkey.** The public equivalent should use the supplied principal and realm for both the target and authenticator. The current helper takes the target from the acquired service ticket and the client constructs the authenticator from its own principal and realm. Go draws the subkey bytes directly at the enctype's key length. The managed client calls `EncryptionKey.Generate`, which applies random-to-key, including DES3 parity processing. The managed authenticator already exposes the raw-byte sequence-and-subkey helper used by the Go factory. [Go factory][factory-go] · [Go subkey generation][subkey-go] · [.NET factory][factory-cs] · [.NET client][client-cs] · [.NET key generation][key-cs] · [.NET authenticator helper][subkey-cs]
- **Reply state and error handling.** For a KRB-ERROR with status 4 and text `policy`, Go populates the result fields during `Unmarshal` and returns the protocol error from `Decrypt`. Managed `Decode` exposes the protocol error, and `ReadResult()` returns the status and both message views without a key. The high-level client throws the protocol error. The binary fixtures contain `61 00 e9 c3 a9` in both reply paths. Go's result string and .NET's `MessageBytes` preserve all five octets. The .NET `Message` view contains a NUL, a replacement character for `e9`, and `é` for `c3 a9`. [Go reply parser and decryptor][error-go] · [.NET reply/result][reply-cs] · [.NET client][client-cs] · [Offline fixtures][reply-fixtures]
- **Client-facing nonzero status.** On a decrypted KRB-PRIV containing a nonzero status, Go's `client.ChangePasswd` returns false and an error containing the status and result. The managed client returns the nonzero `PasswordChangeResult` normally. Both update stored credentials only on success. [Go client][client-result-go] · [.NET client][client-cs]

Go 1.22.2 passed `go test -count=1 ./kadmin` from the pinned module. The managed offline runner passed with .NET SDK 10.0.114. An offline comparison matched DER with the target and realm independently present or absent. The managed reply tests verify the upstream header, nested protocol versions and enctypes, and the synthetic fixtures for encrypted codes 0–7, empty and binary text, and KRB-ERROR policy results. [Fixture provenance](README.md#kerberos-reference-fixtures) · [Go reply assertions][reply-test] · [Managed reply tests][reply-test-cs]

Regenerate the reply fixtures from the pinned Go module with Go 1.22.2. Each row records the case, three header values, status, result octets in hex, and complete reply in hex. [Go oracle][reply-oracle] · [Offline fixtures][reply-fixtures]

```sh
GOWORK=off GOTOOLCHAIN=go1.22.2 go -C /path/to/gokrb5/v8 run -mod=readonly \
  /path/to/smb/tests/Kerberos.Tests/Reference/kpasswd_replies_oracle.go \
  > tests/Kerberos.Tests/Reference/kpasswd-replies.txt
```

[package]: https://github.com/jcmturner/gokrb5/tree/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/kadmin
[data-go]: https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/kadmin/changepasswddata.go#L9-L23
[framing]: https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/kadmin/message.go#L14-L76
[reply-go]: https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/kadmin/message.go#L25-L35
[error-go]: https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/kadmin/message.go#L69-L114
[decrypt-go]: https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/kadmin/message.go#L94-L114
[factory-go]: https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/kadmin/passwd.go#L11-L68
[subkey-go]: https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/types/Authenticator.go#L51-L64
[statuses-go]: https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/client/passwd.go#L11-L20
[client-result-go]: https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/client/passwd.go#L41-L49
[data-test]: https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/kadmin/changepasswddata_test.go#L13-L29
[reply-test]: https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/kadmin/message_test.go#L13-L35
[client-test-go]: https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/client/client_integration_test.go#L705-L730
[statuses-cs]: ../../../src/Kerberos/KerberosPasswordChange.cs#L8-L18
[data-cs]: ../../../src/Kerberos/KerberosPasswordChange.cs#L20-L34
[request-cs]: ../../../src/Kerberos/KerberosPasswordChange.cs#L37-L64
[factory-cs]: ../../../src/Kerberos/KerberosPasswordChange.cs#L66-L88
[reply-cs]: ../../../src/Kerberos/KerberosPasswordChange.cs#L108-L152
[result-cs]: ../../../src/Kerberos/KerberosPasswordChange.cs#L91-L106
[decrypt-cs]: ../../../src/Kerberos/ProtectedMessages.cs#L82-L87
[key-cs]: ../../../src/Kerberos/KerberosCryptography.cs#L70-L110
[subkey-cs]: ../../../src/Kerberos/ApplicationMessages.cs#L124-L135
[client-cs]: ../../../src/Kerberos/KerberosClient.cs#L543-L579
[data-test-cs]: ../Program.cs#L75-L76
[request-test-cs]: ../Program.cs#L77-L78
[reply-test-cs]: ../PasswordChangeReplyTests.cs
[reply-oracle]: kpasswd_replies_oracle.go
[reply-fixtures]: kpasswd-replies.txt
[live-test]: ../Program.cs#L488-L507
