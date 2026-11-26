# gokrb5 v8.4.4 messages audit

The initial managed baseline for this audit was `d91200a`. The deterministic comparisons include the subsequent codec changes. The inventory covers all nine production files in the pinned `messages` package. It accounts for 204 declarations and members across 23 types, 10 package functions, 41 receiver methods, 126 named fields and four embedded fields. The two request embeddings also promote five fields each, and the two reply embeddings promote eight each. The request and reply field rows below cover those promoted access paths. Counts come from the Go AST of the commit tree. [Pinned package source](https://github.com/jcmturner/gokrb5/tree/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/messages)

## Models and receiver methods

An arrow maps a Go field or method to its managed counterpart. A member listed on its own has the same name on the mapped C# model. `MsgType` on each fixed-format envelope is represented by the listed `KerberosIana.MessageType` constant and the codec's validated format. Go exposes those values as writable instance fields. Managed constructors, init properties and returned values cover the ordinary construction and inspection patterns below.

| Go model | Managed type and field mapping | Receiver methods |
| --- | --- | --- |
| `APReq` | `ApplicationRequest`. `PVNO → Version`, `MsgType → KRB_AP_REQ`, `APOptions → Options`, `Ticket`, `EncryptedAuthenticator → Authenticator`. After successful verification, `KerberosAcceptance.Authenticator` exposes the accepted identity, time, sequence number and checksum, subkey and authorization-data types. The envelope has no mutable plaintext field. `KerberosClientContext.Authenticator` exposes the outgoing GSS authenticator. | `Marshal → Encode`, `Unmarshal → Decode`. `DecryptAuthenticator` is internal and returns the authenticator. Public composition uses `KerberosCryptography.Decrypt` and `KerberosAuthenticator.Decode` with usage 7 for `krbtgt` and 11 otherwise. `Verify → KerberosService.Verify` covers service acceptance and returns a `KerberosAcceptance`. It includes replay checking and PAC policy. A standalone AP-REQ validation result with both decrypted parts is missing. |
| `APRep` | `ApplicationReply`. `PVNO → Version`, `MsgType → KRB_AP_REP`, `EncPart → EncryptedPart`. | `Unmarshal → Decode`. A KRB-ERROR produces a `KerberosException` with the decoded protocol error. |
| `EncAPRepPart` | `ApplicationReplyPart`. `CTime → ClientTime`, `Cusec → ClientMicroseconds`, `Subkey`, `SequenceNumber`. | `Unmarshal → Decode`. |
| `ASReq` | `KdcRequest` with `Type = KdcRequestType.Authentication`. Embedded `KDCReqFields` is flattened onto the record. | `Marshal → Encode`, `Unmarshal → Decode` and inspect `Type`. |
| `TGSReq` | `KdcRequest` with `Type = KdcRequestType.TicketGranting`. Embedded `KDCReqFields` is flattened onto the record. | `Marshal → Encode`, `Unmarshal → Decode` and inspect `Type`. |
| `KDCReqFields` | `KdcRequest`. `PVNO → Version`, `MsgType → (int)Type`, `PAData → Preauthentication`, `ReqBody → Body`, `Renewal`. `Body.Options.IsSet(KerberosIana.FlagIndex.Renew)` represents renewal on the wire. The `Renewal` metadata defaults to false when decoded and controls the renewal options used when constructing an ordinary TGS referral. | |
| `KDCReqBody` | `KdcRequestBody`. `KDCOptions → Options`, `CName → Client`, `Realm`, `SName → Service`, `From`, `Till`, `RTime → RenewUntil`, `Nonce` as `uint`, `EType → EncryptionTypes`, `Addresses`, `EncAuthData → EncryptedAuthorizationData`, `AdditionalTickets`. | `Marshal → Encode`, `Unmarshal → Decode`. |
| `ASRep` | `KdcReply` with `RequestType = KdcRequestType.Authentication`. Embedded `KDCRepFields` is flattened onto the record. | `Marshal → Encode`, `Unmarshal → Decode` and inspect `RequestType`. `DecryptEncPart → KerberosClient.DecryptAsReply` returns the validated decoded part for the configured client's own ordinary AS reply. `Verify → KerberosClient.VerifyAsReply`. |
| `TGSRep` | `KdcReply` with `RequestType = KdcRequestType.TicketGranting`. Embedded `KDCRepFields` is flattened onto the record. | `Marshal → Encode`, `Unmarshal → Decode` and inspect `RequestType`. `DecryptEncPart → KdcReply.DecryptTgsReplyPart` returns a separate `KdcReplyPart`. `Verify → KdcReply.VerifyTgsReply` checks a caller-supplied request and decrypted reply part. When the request omits the client, callers supply the authenticated client principal. The regular TGS exchange uses the same decryption and binding checks. |
| `KDCRepFields` | `KdcReply`. `PVNO → Version`, `MsgType → (int)RequestType + 1`, `PAData → Preauthentication`, `CRealm → ClientRealm`, `CName → Client`, `Ticket`, `EncPart → EncryptedPart`. `KdcExchangeResult.ReplyMetadata` projects the validated metadata of `DecryptedEncPart` after a successful exchange. Standalone AS or TGS decryption returns the full part separately. | |
| `EncKDCRepPart` | `KdcReplyPart` exposes `Key`, `LastReqs → LastRequests`, `Nonce` as `uint`, `KeyExpiration`, `Flags`, `AuthTime`, `StartTime`, `EndTime`, `RenewTill → RenewUntil`, `SRealm → ServiceRealm`, `SName → Service`, `CAddr → Addresses`, and `EncPAData → Preauthentication`. It also provides the decoded `ApplicationTag` and the PA-DATA presence flag `HasPreauthentication`. The exchange result's `KdcReplyMetadata` projects those fields except `Key`. | `Marshal → KdcReplyPart.Encode`, `Unmarshal → KdcReplyPart.Decode`. Re-encoding a decoded reply writes tag 25. An explicit `ApplicationTag` assignment selects the output tag. |
| `LastReq` | `KdcLastRequest`. `LRType → Type`, `LRValue → Time`. | |
| `KRBCred` | `KerberosCredentialMessage`. `PVNO → Version`, `MsgType → KRB_CRED`, `Tickets`, `EncPart → EncryptedPart`. Gap for `DecryptedEncPart`. | `Unmarshal → Decode`. Gap for `DecryptEncPart` with usage 14 and typed credential metadata. `KerberosCryptography.Decrypt` exposes the plaintext bytes for a supplied key. |
| `EncKrbCredPart` | `KerberosCredentialPartMetadata` exposes the ticket-info sequence, nonce, timestamp, microseconds and sender/recipient addresses. | `Decode` reads the already unprotected application-tag-29 value. [Field and fixture map](../../../docs/kerberos-api/krb-cred-metadata.md) |
| `KrbCredInfo` | `KerberosCredentialInfoMetadata` exposes the key algorithm, principal names and realms, flags, ticket times and addresses. | The metadata decoder discards key-value bytes. |
| `KRBError` | `KerberosErrorMessage`. `PVNO → Version`, `MsgType → KRB_ERROR`, `CTime → ClientTime`, `Cusec → ClientMicroseconds`, `STime → ServerTime`, `Susec → ServerMicroseconds`, `ErrorCode → Code`, `CRealm → ClientRealm`, `CName → Client`, `Realm → ServiceRealm`, `SName → Service`, `EText → Text`, `EData → Data`. | `Marshal → Encode`, `Unmarshal → Decode`, `Error → ToException().Message`. The exception retains the decoded error in `ProtocolError`. |
| `KRBPriv` | `KerberosPrivateMessage`. `PVNO → Version`, `MsgType → KRB_PRIV`, `EncPart → EncryptedPart`, `DecryptedEncPart → Decrypt(key)` result. The C# body is returned separately. | `Marshal → Encode`, `Unmarshal → Decode`, `EncryptEncPart → KerberosPrivateMessage.Encrypt(body, key)`, `DecryptEncPart → Decrypt(key)`. |
| `EncKrbPrivPart`, `KRBSafeBody` | Both use `ProtectedMessageBody`. `UserData → Data`, `Timestamp`, `Usec → Microseconds`, `SequenceNumber`, `SAddress → Sender`, `RAddress → Recipient`. | `EncKrbPrivPart.Unmarshal → ProtectedMessageBody.DecodePrivate`. The safe body is decoded within `KerberosSafeMessage.Decode`. |
| `KRBSafe` | `KerberosSafeMessage`. `PVNO → Version`, `MsgType → KRB_SAFE`, `SafeBody → Body`, `Cksum → Checksum`. | `Unmarshal → Decode`. |
| `Ticket` | `Ticket`. `TktVNO → Version`, `Realm`, `SName → Service`, `EncPart → EncryptedPart`. `KerberosAcceptance.Ticket` projects the verified ticket body separately from the envelope. | `Marshal → Encode`, `Unmarshal → Decode`. `Decrypt` is internal. `DecryptEncPart` key selection is inside `KerberosService.Verify` and can use `KeytabPrincipal`. `Valid → KerberosServiceTicket.ValidateLifetime` for authenticated metadata. `GetPACType` has service-context coverage via `KerberosAcceptance.Pac` and raw PAC verification via `KerberosPac.Decode(...).Verify(key)`. Independent ticket decryption and PAC extraction APIs are missing. |
| `EncTicketPart` | `KerberosTicketPartMetadata` exposes `Flags`, `KeyType`, `CRealm → ClientRealm`, `CName → Client`, `Transited`, `AuthTime`, `StartTime → EncodedStartTime`, `EndTime`, `RenewTill → RenewUntil`, `CAddr → Addresses`, and top-level `AuthorizationDataTypes`. `HasAddresses` and `HasAuthorizationData` distinguish absent and empty sequences. After service verification, `KerberosAcceptance.Ticket` provides the accepted ticket metadata. `EncryptedTicketPart` retains the key and authorization payloads internally. | `KerberosTicketPartMetadata.Decode` reads one complete plaintext application-tag-3 value. |
| `TransitedEncoding` | `TransitedEncoding`. `TRType → Type`, `Contents`. The internal ticket decoder uses the same codec for `EncryptedTicketPart.Transited` during service verification. | Standalone DER through `Encode` and `Decode`. |

## Package functions

| Go function | Managed equivalent or gap |
| --- | --- |
| `NewAPReq` | `ApplicationRequest.Create(ticket, sessionKey, authenticator, flags)` presents an issued ticket and encrypts the authenticator with the ticket's session key. The encrypted authenticator carries the ticket's KVNO. Omitting `flags` gives the same 32 clear bits as Go. Callers can supply a `KerberosFlags` value directly. The managed client uses the same factory. |
| `NewASReq`, `NewASReqForTGT`, `NewASReqForChgPasswd` | `KdcRequest.CreateAsRequest`, `CreateAsRequestForTgt`, and `CreateAsRequestForPasswordChange`. Each accepts the realm, configuration, client principal, and optional clock. The generic factory also accepts the service principal. The managed client uses the same factories. |
| `NewTGSReq` | `KdcRequest.CreateTgsRequest(realm, configuration, client, tgt, sessionKey, service, renewal, clock)` returns an authenticated request using the caller's issued TGT and session key. The client exchange shares body construction and PA-TGS-REQ generation with this factory. |
| `NewUser2UserTGSReq` | `KdcRequest.CreateUserToUserTgsRequest(realm, configuration, client, tgt, sessionKey, service, verifyingTgt, renewal, clock)` also includes the recipient's verifying TGT as the sole additional ticket and sets `EncTktInSkey` before checksumming the body. `KerberosClient.GetUserToUserTicketAsync` uses the same construction. |
| `NewKRBError` | `KerberosErrorMessage.Create` uses UTC and supplies the current microsecond component. Its clock argument allows deterministic construction. |
| `NewKRBPriv` | `new ProtectedMessageBody(...)` followed by `KerberosPrivateMessage.Encrypt(body, key)` covers the ordinary two-step Go result. The C# encrypted envelope and plaintext body are separate objects. |
| `NewTicket` | Missing. Go issues a ticket for caller-supplied principals, validity times and a service keytab, generating and returning its session key. C# has `KerberosCryptography.GenerateKey`, `Keytab.GetEncryptionKey` and `KerberosCryptography.Encrypt` but lacks a ticket-part encoder and issuance helper for this operation. |
| `MarshalTicketSequence` | `KdcRequestBody.AdditionalTickets` and `KerberosCredentialMessage.Tickets` expose embedded sequence encoding via their enclosing codecs. Internal `KdcRequestBody.WriteTickets` writes a universal sequence. `Ticket.EncodeSequence` returns the standalone retaggable `Asn1RawValue`. |

Send the encoded authenticated request directly to the trusted KDC with `KdcTransport.ExchangeAsync`. `KerberosClient.TgsExchangeAsync` accepts the client request template and adds its own PA-TGS-REQ.

## Deterministic comparisons

The Go oracle runs from the checkout at the pin and uses existing MIT vectors plus fixed synthetic data. The managed probe and codec tests use public APIs. The comparisons normalize generated times and nonces and compare the authenticated plaintext for TGS-REQ and KRB-PRIV.

| Case | Observation |
| --- | --- |
| Standalone AP request factory | The Go and managed factories produce KRB_AP_REQ version 5 with 32 clear option bits by default and preserve the supplied ticket. Decryption with the ticket session key yields the same authenticator DER with usage 7 for the TGT and 11 for the service ticket. The other usage fails in each case. The managed factory also round trips explicitly supplied option bits, including extension bits. |
| Standalone AS request factories | Normalizing the nonce and clock gives identical DER for the default TGT, a configured service, and password change. A fourth case matches for an address-bearing request after omitting machine-specific interface addresses. Six more fixtures cover all three factories with empty and unknown-only enctype configurations. Each produces an empty enctype sequence. The managed client separately checks for a supported enctype before starting an exchange. Managed tests also verify local address inclusion and preservation of extended option bits. |
| Password-change AS request, 8-hour ticket lifetime and configured 3-hour renew lifetime | Both constructors initialize empty PA-DATA and emit `a3 02 30 00`. Both use a 48-hour renewal interval for this request. C# preserves absent, empty and populated PA-DATA when reading and writing KDC messages. |
| Standalone TGS request factories | Ordinary and user-to-user requests match for defaults, configured flags and lifetimes with renewal, and an unknown-only enctype configuration with renewal. Both include one PA-TGS-REQ with AP options clear. The AP-REQ presents the caller TGT and the authenticator carries its realm. Both implementations decrypt with usage 7 and verify the original body checksum with usage 6 before comparing the normalized request and authenticator DER. Only the user-to-user request emits additional tickets with the supplied recipient TGT. An unknown-only configuration emits the required empty enctype sequence. |
| Ordinary TGS renewal and referrals | With no configured renew lifetime, both factories set the `Renew` and `Renewable` flags when renewal is requested. Changing `Renewal` leaves the encoded initial request byte-for-byte identical. A fresh decoder defaults the metadata to false. An ordinary referral generates the renewal flags from the metadata even when the initial wire flags differ. The normalized request DER matches the vectors from `kdc_renewal_oracle.go`. |
| Managed user-to-user referral | The client preserves the verifying TGT and user-to-user options after a referral. The referral fixture decrypts each request with the corresponding session key and verifies the checksum over the transmitted body. |
| Live standalone TGS requests | A disposable MIT KDC issued both a service ticket and a user-to-user ticket. The managed probe verified both replies using the requesting client's issued TGT session key. The separate recipient's issued TGT session key decrypted the user-to-user ticket. |
| Two tickets in the request body | C# reproduces the Go body DER including context tag 11. The standalone ticket sequence also matches the complete universal SEQUENCE bytes and the constructed context-specific tag 0. |
| Standalone `TransitedEncoding` | Direct Go ASN.1 encoding and the managed codec produce identical DER for the zero value, both signed 32-bit limits, and opaque contents with zero and high bytes. The managed decoder requires both fields and consumes the complete DER value. [Fixtures](transited-encoding.txt) · [Managed checks](../MessageCodecTests.cs) |
| Standalone ticket metadata and KDC addresses | Pinned Go distinguishes absent and present-empty lists in the ticket, KDC request body and KDC reply part. The NuGet consumer compares all three codecs on omitted, empty and populated cases. The ticket cases also exercise independent field presence, optional times, a signed algorithm ID, and the ordered top-level authorization types `1, -7, 1`. The populated addresses include a duplicate and opaque legacy bytes. Assign `null` to `KdcRequestBody.Addresses` or `KdcReplyPart.Addresses` to omit the field, and `[]` to encode an empty sequence. [Go oracle](standalone_protocol_codecs_oracle.go) · [DER vectors](standalone-protocol-codecs.txt) · [NuGet consumer](../../packaging/KerberosConsumer.cs) |
| Encrypted KDC reply part with application tag 26 | Both decode tag 26 and re-encode it as tag 25. The managed property reports the input tag. Explicitly setting it to 26 writes tag 26. |
| KRB-PRIV body with optional microseconds and sequence number | Both implementations omit the optional integers when assigned zero and emit identical DER when both equal 7. |
| Well-formed KRB-ERROR passed to the AP-REP decoder | Both return the decoded protocol error, including code 60 in the MIT fixture. The managed exception exposes the original error message via `ProtocolError`. |
| KRB-CRED with the pinned MIT credential-part vector encrypted under a synthetic AES key | Go decrypts and exposes two ticket-info entries and nonce 42. In .NET, compose `KerberosCryptography.Decrypt` with `KerberosCredentialPartMetadata.Decode` to read those fields and the nonsecret metadata for each ticket. |

### Standalone AS reply decryption and verification

Call `client.DecryptAsReply(request, reply)` with the original request as sent, including its PA-DATA. A negotiated FAST checksum verifies the bytes produced by `request.Encode()`. After an exchange, `KdcExchangeResult.Request` is the effective request. The client uses its configured long-term password or keytab, the clock in `KerberosClientOptions`, and `configuration.Defaults.ClockSkew`. Password validation uses reply-supplied parameters when available, followed by any matching enctype parameters learned by this client and then the default salt and parameters. A client loaded solely from a FILE cache receives `NoKey` for a matching reply.

Go's `DecryptEncPart(creds)` returns the long-term reply-decryption key and stores `DecryptedEncPart` on the receiver. `DecryptAsReply` clears that temporary key and returns the authenticated `KdcReplyPart` with its session key and encrypted PA-DATA. The caller owns the returned buffers and should clear the session key after use. `VerifyAsReply` performs the same validations, clears the decoded key and PA-DATA, and returns normally on success. Both managed operations perform verification offline, throw on failure, and leave the request, encrypted reply, and client state untouched. [Pinned Go decryption and verification](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/messages/KDCRep.go#L215-L302)

The managed AS exchange and offline verifier share the checks for client and service identity, realms, nonce, requested addresses, authentication time, and the negotiated FAST checksum. Both also require the outer ticket service and realm to match the request. When the request asks for a FAST negotiation checksum and the reply sets `EncPARep`, the checksum must be present and valid for the reply key. [RFC 6806, section 11](https://www.rfc-editor.org/rfc/rfc6806.html#section-11)

The live MIT six-profile test decrypts and verifies each KDC reply with a fresh offline client using the corresponding password or keytab. It compares the result with the online exchange metadata and exercises rejection of changes to the client, realms, ticket service, reply type and version, nonce, addresses, ciphertext, checksum-bound request bytes, and clock. It also checks the encoded inputs and both ticket caches. The packaged API consumer checks ownership of the decoded PA-DATA. [Managed MIT fixture](../KdcProfileTests.cs) · [NuGet consumer](../../packaging/KerberosConsumer.cs)

### Client exchange reply metadata

`AsExchangeAsync`, `TgsExchangeAsync` and `GenerateAndExchangeTgsAsync` return `ReplyMetadata` for the validated reply to `Request`. When the client follows a TGS referral, the result describes the final exchange. Optional times use `null` when absent on the wire. `ReplyMetadata.Preauthentication` preserves encrypted PA-DATA types and values in reply order, including repeated types and empty values. The list is empty for both omitted and present-empty fields, and `HasPreauthentication` reports whether the field was present. The result owns its address and PA-DATA bytes. The two-argument `KdcExchangeResult` constructor, deconstruction and record equality use `Request` and `Reply`. An envelope created with that constructor has `ReplyMetadata == null`.

The pinned Go and managed clients each obtain a TGT, a service ticket, and an address-bearing TGT from the MIT 1.16.1 fixture. The comparison expresses generated times and nonces relative to their exchanges. It checks the principal, flags, last-request entries, addresses, optional times, and encrypted PA-DATA presence with and without FAST negotiation. The managed test also replays issued replies to exercise nonce and FAST checksum failures. It checks cache state after rejection and caller edits. [Go oracle](kdc_exchange_metadata_oracle.go), [managed comparison](../ExchangeMetadataTests.cs), [MIT fixture runner](../verify-pinned-client.sh)

The offline synthetic AS and TGS replies cover omitted, present-empty, and populated encrypted PA-DATA. The NuGet consumer also verifies the populated case with a distinct outer PA-DATA entry and checks that mutating one result leaves the other result's bytes intact. [Go oracle](kdc_preauthentication_oracle.go), [offline exchanges](../ServiceCacheMetadataTests.cs), [package consumer](../../packaging/KerberosConsumer.cs)

### Standalone TGS reply decryption

Call `reply.DecryptTgsReplyPart(sessionKey)` with the established session key that authenticated the ordinary TGS request. The managed method checks that the reply advertises the session key's encryption type. Both peers select the encryption profile from the supplied key, verify ciphertext integrity with key usage 8 before decoding, and accept encrypted-part application tags 25 and 26. The managed method returns a fresh `KdcReplyPart` owning its key, addresses and PA-DATA bytes. Go assigns the decoded part to `TGSRep.DecryptedEncPart`. [Pinned Go method](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/messages/KDCRep.go#L304-L317)

For the same authenticated AES128 ciphertext with AES256 advertised in the reply envelope, the pinned Go method decrypts with the supplied AES128 key. The managed method rejects the envelope with `BadIntegrity`. The regular managed TGS exchange applies the same check. [Pinned Go profile selection](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/crypto/crypto.go#L160-L174) · [Managed check](../../../src/Kerberos/KdcMessages.cs#L476) · [Offline assertion](../TgsReplyVerificationTests.cs)

The managed method throws `MessageType` for an AS reply and `BadIntegrity` for an enctype mismatch, wrong AES key, or modified AES ciphertext. ASN.1 errors from authenticated plaintext propagate from `KdcReplyPart.Decode`. Use `VerifyTgsReply` with the original request after decrypting.

The NuGet-only consumer imports a fresh ordinary TGT and requests a service ticket from a disposable MIT KDC. It compares the returned service key with the normal client's cached ticket and checks request binding. It compares the full decoded part with the pinned Go decryptor on the same reply and verifies wrong-key rejection in both libraries. Offline cases exercise both application tags, key usage, malformed plaintext and independent result ownership. [NuGet consumer](../../packaging/KerberosConsumer.cs) · [Go oracle](tgs_reply_decrypt_oracle.go) · [Offline assertions](../TgsReplyVerificationTests.cs)

A separate NuGet-only consumer at `6fa68a0` exercised both standalone APIs in one live session against the [pinned MIT fixture](../../../docs/upstream-baseline.md#fixture-identifiers-and-logs). It called `AsExchangeAsync(CreateAsRequest())`, passed the request and reply to `DecryptAsReply`, and used that part's session key in `DecryptTgsReplyPart` on the subsequent `GenerateAndExchangeTgsAsync` result. It then called `VerifyTgsReply` with the sent request and authenticated principal, and checked the service, request nonce and negotiated encryption type. All twelve combinations of the six published profiles with password and keytab credentials passed. This run used the public `testuser1` fixture and `HTTP/host.test.gokrb5` over loopback TCP.

### Standalone TGS reply verification

Call `reply.VerifyTgsReply(request, decryptedPart, configuration)` with the request as sent and the authenticated plaintext decoded from that reply. When the request omits its client name, pass the authenticated client principal as `client`. `configuration.Defaults.ClockSkew` determines the time tolerance. The optional `clock` defaults to `TimeProvider.System`.

The fixtures use synthetic names, documentation-range IP addresses, nonce 42 and times relative to the verifier's clock. Each Go failure returns `false` with root cause `KRBMessage_Handling_Error`. Managed verification throws `KerberosException` with the listed code on a binding failure. [Pinned Go verifier](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/messages/KDCRep.go#L319-L359), [Go results](tgs-reply-verify.txt)

| Case | Go result | Managed result |
| --- | --- | --- |
| Valid reply, reordered addresses, or client name type changed | `true`, `nil` | Returns normally |
| Canonical service alias in the ticket and decrypted part | `true`, `nil` | Returns normally |
| Client name, ticket realm, decrypted service realm, or nonce differs | `false`, with an error identifying the field | `BadMatch` |
| Reply addresses differ in count or value, or the reply includes unsolicited addresses | `false`, with an address error | `BadAddress` |
| Reply omits addresses | `true`, `nil` | Returns normally |
| Authentication time or start time is within the configured tolerance | `true`, `nil` | Returns normally |
| Both times fall outside the tolerance, or start time is omitted and authentication time falls outside the tolerance | `false`, with a clock skew error | `ClockSkew` |
| Request omits the client name | `false`, with a client name error | Returns normally with the matching `client`, throws `BadMatch` for a mismatched `client`, or throws `ArgumentException` if it is absent |
| Request or reply is an AS message | `TGSReq` and `TGSRep` are distinct types | `MessageType` |

### Standalone ticket lifetime validation

Call `serviceTicket.ValidateLifetime(maxClockSkew, clock)` on a `KerberosServiceTicket` from an authenticated source, such as the result of `KerberosClient.GetServiceTicketAsync`. The optional `TimeProvider` defaults to the system clock. `KerberosService.Verify` uses the same check after decrypting the ticket, with the tolerance resolved from its service options. Use `KerberosService.Verify` to authenticate a received `ApplicationRequest`.

The check returns normally on success. A start further in the future than the specified skew or an `Invalid` flag produces `TicketNotYetValid` (33), with protocol text `service ticket provided is not yet valid`. An end further in the past than the skew produces `TicketExpired` (32), with protocol text `service ticket provided has expired`. A future start or invalid flag takes precedence over expiry. Equality at either skew boundary passes. Omitted starts compare as the zero time. A `KerberosServiceTicket` from a KDC reply with an omitted start has `HasStartTime == false` and exposes `AuthTime` through `StartTime` for cache use. [Pinned Go check](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/messages/Ticket.go#L248-L262)

The oracle freezes Go's clock with `testing/synctest` and calls the pinned `Ticket.Valid` directly. The managed test uses a fixed `TimeProvider` and compares the codes, protocol text and formatted messages, including ordinary valid and expired cases and values one managed tick to either side of a boundary. [Go oracle](ticket_validity_oracle_test.go), [fixtures](ticket-validity.txt), [managed checks](../TicketValidityTests.cs)

## Follow-up scope

Service verification returns accepted ticket and authenticator metadata and, when available, the verified PAC. Both standalone reply accessors return a decoded part for the caller’s authenticated exchange. The [release checklist](../../../docs/release-checklist.md#kerberos-public-contracts-at-the-audited-commit) identifies the remaining gaps in ticket issuance, ticket bodies, and KRB-CRED contracts.

## Reproduce

Run from the SMB repository root. Set `gokrb5` to the path of a Git checkout containing the pin. The AST inventory reads the pinned Git objects directly. The commands also extract those objects into a temporary directory for the Go module build.

```sh
set -e
repo=$PWD
gokrb5=/path/to/gokrb5
reference="$repo/tests/Kerberos.Tests/Reference"
probe_dir=$(mktemp -d)
go run "$reference/messages_api_inventory.go" "$gokrb5" > "$probe_dir/inventory.tsv"
cut -f1 "$probe_dir/inventory.tsv" | sort | uniq -c

mkdir "$probe_dir/gokrb5"
git -C "$gokrb5" archive 47cd2e7744531465a983bf457bac38e6ad8f4684 | tar -x -C "$probe_dir/gokrb5"
(cd "$probe_dir/gokrb5/v8" && go run -mod=readonly "$reference/messages_wire_oracle.go") > "$probe_dir/wire.tsv"
grep '^as-factory-' "$probe_dir/wire.tsv" > "$probe_dir/as-request-factories.txt"
cmp "$probe_dir/as-request-factories.txt" "$reference/as-request-factories.txt"
grep '^transited-' "$probe_dir/wire.tsv" > "$probe_dir/transited-encoding.txt"
cmp "$probe_dir/transited-encoding.txt" "$reference/transited-encoding.txt"
(cd "$probe_dir/gokrb5/v8" && go run -mod=readonly "$reference/tgs_reply_verify_oracle.go") > "$probe_dir/tgs-reply-verify.txt"
cmp "$probe_dir/tgs-reply-verify.txt" "$reference/tgs-reply-verify.txt"
GODEBUG=asynctimerchan=0 GOTOOLCHAIN=go1.26.0 go -C "$probe_dir/gokrb5/v8" test -mod=readonly -count=1 -v \
  "$reference/ticket_validity_oracle_test.go" > "$probe_dir/ticket-validity.log"
sed -n 's/^validity //p' "$probe_dir/ticket-validity.log" > "$probe_dir/ticket-validity.txt"
cmp "$probe_dir/ticket-validity.txt" "$reference/ticket-validity.txt"
dotnet new console --output "$probe_dir/managed" --framework net10.0 --no-restore
cp "$reference/messages_wire_probe.cs.txt" "$probe_dir/managed/Program.cs"
dotnet add "$probe_dir/managed" reference "$repo/src/Kerberos/Kerberos.csproj"
xxd -r -p "$reference/ccache.hex" > "$probe_dir/reference.ccache"
dotnet run --project "$probe_dir/managed" --configuration Release -- "$probe_dir/wire.tsv" "$probe_dir/reference.ccache"
dotnet run --project "$repo/tests/Kerberos.Tests" --configuration Release
```

For the live AP-REQ comparison, use a FILE cache with a fresh TGT and one service ticket from the disposable MIT KDC. Pass the cache path to the Go oracle and use that oracle's output and the same cache as the managed probe's first two arguments. Pass the service keytab as the third argument to verify a fresh AP-REQ for the cache client with `KerberosService.Verify`.

For the live TGS factory check, obtain a fresh TGT in each of two FILE caches for distinct principals in a disposable MIT realm. Supply the fixture's `krb5.conf`, both cache paths and the registered service principal to the managed probe.

```sh
dotnet run --project "$probe_dir/managed" --configuration Release -- \
  --live-tgs "$krb5_conf" "$client_cache" "$recipient_cache" "$service_principal"
```

For standalone TGS reply decryption, use the fixture's host-side KDC endpoint in `krb5_conf`, a fresh MIT FILE cache containing only the client's TGT in `client_cache`, and a registered service principal in `service_principal`. The disposable `TEST.GOKRB5` realm and its fixture principals are listed in the [MIT fixture runner](../verify-pinned-client.sh).

```sh
go -C "$probe_dir/gokrb5/v8" build -mod=readonly -o "$probe_dir/tgs-reply-oracle" \
  "$reference/tgs_reply_decrypt_oracle.go"
export NUGET_PACKAGES="$probe_dir/package-cache"
dotnet pack "$repo/src/Kerberos" -c Release -o "$probe_dir/feed" -p:PackageVersion=0.0.0-tgs-local
dotnet new console --output "$probe_dir/packaged" --framework net10.0 --no-restore
cp "$repo/tests/packaging/KerberosConsumer.cs" "$probe_dir/packaged/Program.cs"
dotnet add "$probe_dir/packaged" package Kerberos --version 0.0.0-tgs-local --source "$probe_dir/feed"
dotnet run --project "$probe_dir/packaged" --configuration Release --no-restore -- \
  --live-tgs-reply "$krb5_conf" "$client_cache" "$service_principal" "$probe_dir/tgs-reply-oracle"
```

The pinned `go test ./messages`, the offline `Kerberos.Tests` Release runner, and both probes ran with Go 1.22.2 and .NET SDK 10.0.114 on Linux. The coverage table reflects the source audit plus these selected comparisons.
