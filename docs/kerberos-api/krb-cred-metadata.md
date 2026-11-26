# KRB-CRED metadata coverage

`KerberosCredentialPartMetadata.Decode` reads a standalone, already unprotected DER value with application tag 29. It returns read-only `KerberosCredentialInfoMetadata` entries in wire order. The parser validates the required key structure, projects its signed algorithm identifier, and discards the key-value octets without copying them. [Managed decoder](../../src/Kerberos/KerberosCredentialPartMetadata.cs)

## Symbol map rows

These are the managed evidence locations for the affected `messages` rows in the [symbol map](symbols.tsv). `surface` denotes a read-only or otherwise narrower projection, following the [map's status definitions](README.md). The Go source is pinned to gokrb5 v8.4.4 at commit `47cd2e7744531465a983bf457bac38e6ad8f4684`. [Pinned Go declarations](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/messages/KRBCred.go#L24-L102)

| Go row | Status | Managed evidence |
| --- | --- | --- |
| `EncKrbCredPart` | `surface` | [`KerberosCredentialPartMetadata`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L7) |
| `EncKrbCredPart.Nouce` | `surface` | [`KerberosCredentialPartMetadata.Nonce`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L13) |
| `EncKrbCredPart.RAddress` | `surface` | [`KerberosCredentialPartMetadata.Recipient`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L17) |
| `EncKrbCredPart.SAddress` | `surface` | [`KerberosCredentialPartMetadata.Sender`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L16) |
| `EncKrbCredPart.TicketInfo` | `surface` | [`KerberosCredentialPartMetadata.TicketInfo`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L12) |
| `EncKrbCredPart.Timestamp` | `surface` | [`KerberosCredentialPartMetadata.Timestamp`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L14) |
| `EncKrbCredPart.Unmarshal` | `surface` | [`KerberosCredentialPartMetadata.Decode`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L21) requires a complete DER value. The Go method also accepts trailing bytes. |
| `EncKrbCredPart.Usec` | `surface` | [`KerberosCredentialPartMetadata.Microseconds`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L15) |
| `KrbCredInfo` | `surface` | [`KerberosCredentialInfoMetadata`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L51) |
| `KrbCredInfo.AuthTime` | `surface` | [`KerberosCredentialInfoMetadata.AuthTime`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L60) |
| `KrbCredInfo.CAddr` | `surface` | [`KerberosCredentialInfoMetadata.Addresses`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L66) |
| `KrbCredInfo.EndTime` | `surface` | [`KerberosCredentialInfoMetadata.EndTime`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L62) |
| `KrbCredInfo.Flags` | `surface` | [`KerberosCredentialInfoMetadata.Flags`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L59) preserves the wire bit length. |
| `KrbCredInfo.Key` | `surface` (partial) | [`KerberosCredentialInfoMetadata.KeyType`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L56) covers `Key.KeyType`. The key-value octets stay opaque. |
| `KrbCredInfo.PName` | `surface` | [`KerberosCredentialInfoMetadata.Client`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L58) |
| `KrbCredInfo.PRealm` | `surface` | [`KerberosCredentialInfoMetadata.ClientRealm`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L57) |
| `KrbCredInfo.RenewTill` | `surface` | [`KerberosCredentialInfoMetadata.RenewUntil`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L63) |
| `KrbCredInfo.SName` | `surface` | [`KerberosCredentialInfoMetadata.Service`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L65) |
| `KrbCredInfo.SRealm` | `surface` | [`KerberosCredentialInfoMetadata.ServiceRealm`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L64) accepts the MIT fixture's GeneralString and Go's IA5String. |
| `KrbCredInfo.StartTime` | `surface` | [`KerberosCredentialInfoMetadata.StartTime`](../../src/Kerberos/KerberosCredentialPartMetadata.cs#L61) |
| `KRBCred.DecryptedEncPart`, `KRBCred.DecryptEncPart` | `missing` | [`KerberosCredentialMessage`](../../src/Kerberos/CredentialMessage.cs#L5) models the outer envelope. |

## Defaults and fixture evidence

On a fresh decode, omitted nonce and microseconds map to `0`, omitted realms to empty strings, and omitted times to the zero date, `0001-01-01T00:00:00Z`. Null names, flags, and addresses correspond to Go's zero structs with nil backing slices. An omitted client address list corresponds to a nil Go slice. Present empty sequences, octet strings, and bit strings remain distinguishable from omission. The required ticket-info sequence can contain zero entries. [Pinned Go oracle](../../tests/Kerberos.Tests/Reference/krb_cred_metadata_oracle.go) · [Managed assertions](../../tests/Kerberos.Tests/KerberosCredentialPartMetadataTests.cs)

The `full` and `optional-omitted` rows contain the exact published MIT vectors. The managed fixture test checks the public decoder's metadata for both entries in each vector. It also uses the internal ASN.1 key reader to compare the fixed dummy octets in all four entries. The Go oracle checks byte-for-byte fixture equality against the pinned source. The two named cases remain partial for public API coverage because the metadata model discards the key-value octets. Two supplemental vectors use empty key-value octet strings and check explicit empties, three-bit flags, ordered mixed address types, signed integers, and an empty ticket-info sequence. [Fixture inputs](../../tests/Kerberos.Tests/Reference/krb-cred-metadata.txt) · [Managed checks](../../tests/Kerberos.Tests/KerberosCredentialPartMetadataTests.cs) · [Pinned upstream tests](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/messages/KRBCred_test.go#L46-L130)

From the SMB repository root, set `gokrb5` to a Git checkout containing the pinned commit.

```sh
reference="$PWD/tests/Kerberos.Tests/Reference"
stage=$(mktemp -d)
git -C "$gokrb5" archive 47cd2e7744531465a983bf457bac38e6ad8f4684 v8 | tar -x -C "$stage"
GOWORK=off go -C "$stage/v8" run -mod=readonly "$reference/krb_cred_metadata_oracle.go" "$reference/krb-cred-metadata.txt"
dotnet run --project tests/Kerberos.Tests/Kerberos.Tests.csproj -c Release
```
