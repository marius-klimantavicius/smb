using System.Globalization;
using System.Security.Cryptography;
using Smb.Kerberos;

internal static class Asn1MessageFixtureTests
{
    private const string Realm = "ATHENA.MIT.EDU";
    private static readonly DateTimeOffset SampleTime = new DateTimeOffset(1994, 6, 10, 6, 3, 17, TimeSpan.Zero);

    internal static void Run(Func<string, byte[]> existingFixture)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Reference", "asn1-message-fixtures.txt");
        var reference = File.ReadLines(path).Where(line => !line.StartsWith('#'))
            .Select(line => line.Split('\t')).ToDictionary(fields => fields[0]);

        CheckApplicationMessages();
        CheckRequests();
        CheckReplies();
        CheckErrors();
        CheckProtectedMessages();

        Fixture Read(string name)
        {
            if (!reference.TryGetValue(name, out var fields))
            {
                var existing = existingFixture(name);
                return new Fixture(name, existing, existing);
            }

            var input = fields[1] == "-" ? existingFixture(name) : Convert.FromHexString(fields[1]);
            return new Fixture(name, input, fields.Length == 3 ? Convert.FromHexString(fields[2]) : input);
        }

        void CheckApplicationMessages()
        {
            var ticket = Read("ticket");
            var decodedTicket = Ticket.Decode(ticket.Input);
            CheckTicket(ticket, decodedTicket, "ticket");
            ticket.Bytes(ticket.Output, decodedTicket.Encode(), "DER");

            foreach (var populated in new[] { true, false })
            {
                var fixture = Read(populated ? "encrypted-ticket-part" : "encrypted-ticket-part-omitted");
                var part = EncryptedTicketPart.Decode(fixture.Input);
                try
                {
                    fixture.Equal(new KerberosFlags(0xfedcba98), part.Flags, "flags");
                    fixture.Equal((EncryptionType)KerberosIana.EncryptionTypeId.DES_CBC_CRC, part.Key.Type, "key type");
                    fixture.Equal(true, CryptographicOperations.FixedTimeEquals("12345678"u8, part.Key.Value),
                        "fixture session key matches");
                    fixture.Equal(Realm, part.ClientRealm, "client realm");
                    CheckPrincipal(fixture, part.Client, "client");
                    fixture.Equal(KerberosIana.TransitedType.DOMAIN_X500_COMPRESS, part.Transited.Type, "transited type");
                    fixture.Bytes("EDU,MIT.,ATHENA.,WASHINGTON.EDU,CS."u8, part.Transited.Contents, "transited contents");
                    fixture.Equal(SampleTime, part.AuthTime, "authentication time");
                    fixture.Equal(SampleTime, part.EndTime, "end time");
                    fixture.Equal(populated ? SampleTime : null, part.StartTime, "start time");
                    fixture.Equal(populated ? SampleTime : null, part.RenewUntil, "renew until");
                    CheckAddresses(fixture, part.Addresses, populated ? 2 : 0);
                    fixture.Equal(populated ? 2 : 0, part.AuthorizationData.Count, "authorization data count");
                    foreach (var entry in part.AuthorizationData)
                    {
                        fixture.Equal(KerberosIana.AuthorizationDataType.ADIfRelevant, entry.Type, "authorization data type");
                        fixture.Bytes("foobar"u8, entry.Data, "authorization data value");
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(part.Key.Value);
                }
            }

            var request = Read("ap-req");
            var apRequest = ApplicationRequest.Decode(request.Input);
            request.Equal(5, apRequest.Version, "version");
            request.Equal(new KerberosFlags(0xfedcba98), apRequest.Options, "AP options");
            CheckTicket(request, apRequest.Ticket, "ticket");
            CheckEncryptedData(request, apRequest.Authenticator, "authenticator");
            request.Bytes(request.Output, apRequest.Encode(), "DER");

            var reply = Read("ap-rep");
            var apReply = ApplicationReply.Decode(reply.Input);
            reply.Equal(5, apReply.Version, "version");
            CheckEncryptedData(reply, apReply.EncryptedPart, "encrypted part");
            reply.Bytes(reply.Output, apReply.Encode(), "DER");

            foreach (var populated in new[] { true, false })
            {
                var part = Read(populated ? "ap-reply-part" : "ap-reply-part-omitted");
                var apPart = ApplicationReplyPart.Decode(part.Input);
                part.Equal(SampleTime, apPart.ClientTime, "client time");
                part.Equal(123456, apPart.ClientMicroseconds, "client microseconds");
                part.Equal(populated ? (EncryptionType)1 : null, apPart.Subkey?.Type, "subkey type");
                if (populated)
                    part.Bytes("12345678"u8, apPart.Subkey!.Value, "fixture subkey bytes");
                part.Equal(populated ? 17L : null, apPart.SequenceNumber, "sequence number");
                part.Bytes(part.Output, apPart.Encode(), "DER");
            }
        }

        void CheckRequests()
        {
            foreach (var (suffix, fields) in new[]
            {
                ("", RequestBodyFields.Populated),
                ("-additional-tickets", RequestBodyFields.AdditionalTickets),
                ("-service", RequestBodyFields.Service)
            })
            {
                var body = Read("kdc-request-body" + suffix);
                var requestBody = KdcRequestBody.Decode(body.Input);
                CheckRequestBody(body, requestBody, fields);
                body.Bytes(body.Output, requestBody.Encode(), "DER");

                foreach (var (name, type) in new[]
                {
                    ("as-request", KdcRequestType.Authentication),
                    ("tgs-request", KdcRequestType.TicketGranting)
                })
                {
                    var fixture = Read(name + suffix);
                    var request = KdcRequest.Decode(fixture.Input);
                    fixture.Equal(5, request.Version, "version");
                    fixture.Equal(type, request.Type, "message type");
                    CheckPreauthentication(fixture, request.HasPreauthentication, request.Preauthentication,
                        fields == RequestBodyFields.Populated);
                    CheckRequestBody(fixture, request.Body, fields);
                    fixture.Bytes(body.Output, request.Body.Encode(), "body DER");
                    fixture.Bytes(fixture.Output, request.Encode(), "DER");
                }
            }
        }

        void CheckReplies()
        {
            CheckCapturedAsReply();
            foreach (var populated in new[] { true, false })
            {
                foreach (var (name, type) in new[]
                {
                    ("as-reply", KdcRequestType.Authentication),
                    ("tgs-reply", KdcRequestType.TicketGranting)
                })
                {
                    var fixture = Read(populated ? name : name + "-omitted");
                    var reply = KdcReply.Decode(fixture.Input);
                    fixture.Equal(5, reply.Version, "version");
                    fixture.Equal(type, reply.RequestType, "request type");
                    CheckPreauthentication(fixture, reply.HasPreauthentication, reply.Preauthentication, populated);
                    fixture.Equal(Realm, reply.ClientRealm, "client realm");
                    CheckPrincipal(fixture, reply.Client, "client");
                    CheckTicket(fixture, reply.Ticket, "ticket");
                    CheckEncryptedData(fixture, reply.EncryptedPart, "encrypted part");
                    fixture.Bytes(fixture.Output, reply.Encode(), "DER");
                }

                var part = Read(populated ? "encrypted-reply-part" : "encrypted-reply-part-omitted");
                var replyPart = KdcReplyPart.Decode(part.Input);
                part.Equal(26, replyPart.ApplicationTag, "application tag");
                part.Equal((EncryptionType)1, replyPart.Key.Type, "key type");
                part.Bytes("12345678"u8, replyPart.Key.Value, "fixture key bytes");
                part.Sequence([new KdcLastRequest(-5, SampleTime), new KdcLastRequest(-5, SampleTime)], replyPart.LastRequests, "last requests");
                part.Equal(42u, replyPart.Nonce, "nonce");
                part.Equal(new KerberosFlags(populated ? 0xfedcba98u : 0xfe5cba98u), replyPart.Flags, "flags");
                part.Equal(SampleTime, replyPart.AuthTime, "authentication time");
                part.Equal(SampleTime, replyPart.EndTime, "end time");
                part.Equal(populated ? SampleTime : null, replyPart.KeyExpiration, "key expiration");
                part.Equal(populated ? SampleTime : null, replyPart.StartTime, "start time");
                part.Equal(populated ? SampleTime : null, replyPart.RenewUntil, "renew until");
                part.Equal(Realm, replyPart.ServiceRealm, "service realm");
                CheckPrincipal(part, replyPart.Service, "service");
                CheckAddresses(part, replyPart.Addresses, populated ? 2 : 0);
                CheckPreauthentication(part, replyPart.HasPreauthentication, replyPart.Preauthentication, populated: false);
                part.Bytes(part.Output, replyPart.Encode(), "Go DER");
                part.Bytes(part.Input, (replyPart with { ApplicationTag = 26 }).Encode(), "explicit tag 26 DER");
            }
        }

        void CheckCapturedAsReply()
        {
            const string realm = "TEST.GOKRB5";
            const string username = "testuser1";
            const EncryptionType enctype = EncryptionType.Aes256CtsHmacSha1;
            const uint nonce = 2069991465;
            var authTime = new DateTimeOffset(2017, 2, 7, 17, 37, 2, TimeSpan.Zero);
            var fixture = Read("as-reply-testuser1");
            var reply = KdcReply.Decode(fixture.Input);
            fixture.Equal(5, reply.Version, "version");
            fixture.Equal(KdcRequestType.Authentication, reply.RequestType, "request type");
            fixture.Equal(realm, reply.ClientRealm, "client realm");
            fixture.Equal(PrincipalNameType.Principal, reply.Client.Type, "client name type");
            fixture.Sequence([username], reply.Client.Components, "client name components");
            fixture.Equal(KerberosIana.PreauthenticationType.PA_ETYPE_INFO2, reply.Preauthentication[0].Type, "first PA-DATA type");
            fixture.Equal(5, reply.Ticket.Version, "ticket version");
            fixture.Equal(realm, reply.Ticket.Realm, "ticket realm");
            fixture.Equal(PrincipalNameType.ServiceInstance, reply.Ticket.Service.Type, "ticket service type");
            fixture.Sequence(["krbtgt", realm], reply.Ticket.Service.Components, "ticket service name");
            fixture.Equal(enctype, reply.Ticket.EncryptedPart.Type, "ticket encryption type");
            fixture.Equal(1u, reply.Ticket.EncryptedPart.KeyVersion, "ticket key version");
            fixture.Equal(enctype, reply.EncryptedPart.Type, "reply encryption type");
            fixture.Equal(0u, reply.EncryptedPart.KeyVersion, "reply key version");
            fixture.Bytes(fixture.Input, reply.Encode(), "DER");

            var keytab = Keytab.Decode(existingFixture("as-reply-testuser1-keytab"));
            var configuration = new KerberosConfiguration
            {
                Defaults = new KerberosLibraryDefaults { DefaultRealm = realm, DnsLookupKdc = false, NoAddresses = true, ClockSkew = TimeSpan.Zero }
            };
            var options = new KerberosClientOptions { AutoRenewTickets = false, TimeProvider = new FixedClock(authTime) };
            using var withKeytab = KerberosClient.WithKeytab(username, realm, keytab, configuration, options);
            using var withPassword = KerberosClient.WithPassword(username, realm, "passwordvalue", configuration, options);
            var request = withKeytab.CreateAsRequest();
            request = request with { Body = request.Body with { Nonce = nonce } };
            withKeytab.VerifyAsReply(request, reply);
            withPassword.VerifyAsReply(request, reply);

            var keytabPart = withKeytab.DecryptAsReply(request, reply);
            try
            {
                CheckPart(keytabPart);
                var passwordPart = withPassword.DecryptAsReply(request, reply);
                try
                {
                    CheckPart(passwordPart);
                    fixture.Equal(true, CryptographicOperations.FixedTimeEquals(keytabPart.Key.Value, passwordPart.Key.Value),
                        "matching session keys");
                }
                finally { CryptographicOperations.ZeroMemory(passwordPart.Key.Value); }
            }
            finally { CryptographicOperations.ZeroMemory(keytabPart.Key.Value); }

            var cache = CredentialCache.Decode(existingFixture("ccache"));
            using var cacheClient = KerberosClient.FromCredentialCache(cache, configuration, options);
            var cachedSession = cacheClient.GetSessionTimes(realm)
                ?? throw new InvalidOperationException("The FILE cache fixture lacks a TGT session.");
            var cachedServices = cacheClient.GetServiceCacheMetadata().ToJson();
            try
            {
                _ = cacheClient.DecryptAsReply(request, reply);
                throw new InvalidOperationException("A FILE cache supplied credentials for AS reply decryption.");
            }
            catch (KerberosException error) when (error.Code == KerberosErrorCode.NoKey) { }
            fixture.Equal(cachedSession, cacheClient.GetSessionTimes(realm), "retained TGT session");
            fixture.Equal(cachedServices, cacheClient.GetServiceCacheMetadata().ToJson(), "retained service cache");

            void CheckPart(KdcReplyPart part)
            {
                fixture.Equal(enctype, part.Key.Type, "decrypted key type");
                fixture.Equal(32, part.Key.Value.Length, "decrypted key size");
                fixture.Sequence([new KdcLastRequest(0, DateTimeOffset.UnixEpoch)], part.LastRequests, "decrypted last requests");
                fixture.Equal(nonce, part.Nonce, "decrypted nonce");
                fixture.Equal<DateTimeOffset?>(null, part.KeyExpiration, "decrypted key expiration");
                fixture.Equal(authTime, part.AuthTime, "decrypted authentication time");
                fixture.Equal<DateTimeOffset?>(null, part.StartTime, "decrypted start time");
                fixture.Equal(new DateTimeOffset(2017, 2, 8, 5, 37, 2, TimeSpan.Zero), part.EndTime, "decrypted end time");
                fixture.Equal<DateTimeOffset?>(new DateTimeOffset(2017, 2, 8, 5, 50, 2, TimeSpan.Zero), part.RenewUntil, "decrypted renew until");
                fixture.Equal(realm, part.ServiceRealm, "decrypted service realm");
                fixture.Equal(PrincipalNameType.ServiceInstance, part.Service.Type, "decrypted service type");
                fixture.Sequence(["krbtgt", realm], part.Service.Components, "decrypted service name");
            }
        }

        void CheckErrors()
        {
            foreach (var populated in new[] { true, false })
            {
                var fixture = Read(populated ? "krb-error" : "krb-error-omitted");
                var status = reference[fixture.Name + "-status"];
                var errorCode = (KerberosErrorCode)int.Parse(status[1], CultureInfo.InvariantCulture);
                var error = KerberosErrorMessage.Decode(fixture.Input);
                fixture.Equal(5, error.Version, "version");
                fixture.Equal(errorCode, error.Code, "error code");
                fixture.Equal(SampleTime, error.ServerTime, "server time");
                fixture.Equal(123456, error.ServerMicroseconds, "server microseconds");
                fixture.Equal(Realm, error.ServiceRealm, "service realm");
                CheckPrincipal(fixture, error.Service, "service");
                fixture.Equal(populated ? SampleTime : null, error.ClientTime, "client time");
                fixture.Equal<int?>(123456, error.ClientMicroseconds, "client microseconds");
                fixture.Equal(populated ? Realm : null, error.ClientRealm, "client realm");
                CheckPrincipal(fixture, error.Client, "client", populated);
                fixture.Equal(populated ? "krb5data" : null, error.Text, "error text");
                if (populated)
                    fixture.Bytes("krb5data"u8, error.Data ?? [], "error data");
                else
                    fixture.Equal<byte[]?>(null, error.Data, "error data");
                fixture.Bytes(fixture.Output, error.Encode(), "DER");

                CheckStatus("KRB-ERROR", error.ToException());
                foreach (var (name, decode) in new (string Name, Action Decode)[]
                {
                    ("AS/TGS-REP", () => KdcReply.Decode(fixture.Input)),
                    ("AP-REP", () => ApplicationReply.Decode(fixture.Input)),
                    ("KRB-PRIV", () => KerberosPrivateMessage.Decode(fixture.Input)),
                    ("KRB-SAFE", () => KerberosSafeMessage.Decode(fixture.Input))
                })
                {
                    try { decode(); }
                    catch (KerberosException exception)
                    {
                        CheckStatus(name, exception);
                        continue;
                    }
                    throw new InvalidOperationException($"{fixture.Name} {name} did not return a protocol error.");
                }

                void CheckStatus(string source, KerberosException exception)
                {
                    fixture.Equal(errorCode, exception.Code, $"{source} status code");
                    fixture.Equal(status[2], exception.Message, $"{source} status text");
                    fixture.Bytes(fixture.Output, exception.ProtocolError?.Encode() ?? [], $"{source} protocol error DER");
                }
            }
        }

        void CheckProtectedMessages()
        {
            var envelope = Read("krb-priv");
            var privateMessage = KerberosPrivateMessage.Decode(envelope.Input);
            envelope.Equal(5, privateMessage.Version, "version");
            CheckEncryptedData(envelope, privateMessage.EncryptedPart, "encrypted part");
            envelope.Bytes(envelope.Output, privateMessage.Encode(), "DER");

            foreach (var populated in new[] { true, false })
            {
                var part = Read(populated ? "krb-priv-part" : "krb-priv-part-omitted");
                var body = ProtectedMessageBody.DecodePrivate(part.Input);
                CheckProtectedBody(part, body, populated);
                part.Bytes(part.Output, body.EncodePrivate(), "DER");

                var safe = Read(populated ? "krb-safe" : "krb-safe-omitted");
                var safeMessage = KerberosSafeMessage.Decode(safe.Input);
                safe.Equal(5, safeMessage.Version, "version");
                CheckProtectedBody(safe, safeMessage.Body, populated);
                safe.Equal(1, safeMessage.Checksum.Type, "checksum type");
                safe.Bytes("1234"u8, safeMessage.Checksum.Value, "checksum");
                safe.Bytes(safe.Output, safeMessage.Encode(), "DER");
            }

            envelope.Bytes(envelope.Output, privateMessage.Encode(), "DER after decoding the separate body");

            var credential = Read("krb-cred");
            var credentialMessage = KerberosCredentialMessage.Decode(credential.Input);
            credential.Equal(5, credentialMessage.Version, "version");
            credential.Equal(2, credentialMessage.Tickets.Count, "ticket count");
            for (var index = 0; index < credentialMessage.Tickets.Count; index++)
                CheckTicket(credential, credentialMessage.Tickets[index], $"ticket {index + 1}");
            CheckEncryptedData(credential, credentialMessage.EncryptedPart, "encrypted part");

            // Decode validates the message type, which is implicit in the managed model.
            var encoded = credentialMessage.Encode();
            var header = KerberosAsn.ReadApplication(encoded, KerberosIana.ApplicationTag.KRBCred);
            _ = KerberosAsn.ReadInt(header, 0);
            credential.Equal(KerberosIana.MessageType.KRB_CRED, KerberosAsn.ReadInt(header, 1), "message type");
            credential.Bytes(credential.Output, encoded, "DER");
        }
    }

    private static void CheckRequestBody(Fixture fixture, KdcRequestBody body, RequestBodyFields fields)
    {
        var populated = fields == RequestBodyFields.Populated;
        var hasTickets = fields != RequestBodyFields.Service;
        fixture.Equal(new KerberosFlags(fields == RequestBodyFields.AdditionalTickets ? 0xfedcba98u : 0xfedcba90u),
            body.Options, "KDC options");
        CheckPrincipal(fixture, body.Client, "client", populated);
        fixture.Equal(Realm, body.Realm, "realm");
        CheckPrincipal(fixture, body.Service, "service", fields != RequestBodyFields.AdditionalTickets);
        fixture.Equal(populated ? SampleTime : null, body.From, "from time");
        fixture.Equal(SampleTime, body.Till, "till time");
        fixture.Equal(populated ? SampleTime : null, body.RenewUntil, "renew until");
        fixture.Equal(42u, body.Nonce, "nonce");
        fixture.Sequence([(EncryptionType)0, (EncryptionType)1], body.EncryptionTypes, "encryption types");
        CheckAddresses(fixture, body.Addresses, populated ? 2 : 0);
        if (populated)
            CheckEncryptedData(fixture, body.EncryptedAuthorizationData, "encrypted authorization data");
        else
            fixture.Equal(null, body.EncryptedAuthorizationData, "encrypted authorization data");
        fixture.Equal(hasTickets ? 2 : 0, body.AdditionalTickets.Count, "additional ticket count");
        foreach (var ticket in body.AdditionalTickets)
            CheckTicket(fixture, ticket, "additional ticket");
    }

    private static void CheckPreauthentication(Fixture fixture, bool present, IReadOnlyList<PreauthenticationData> data, bool populated)
    {
        fixture.Equal(populated, present, "PA-DATA presence");
        fixture.Equal(populated ? 2 : 0, data.Count, "PA-DATA count");
        foreach (var item in data)
        {
            fixture.Equal(KerberosIana.PreauthenticationType.PA_SAM_RESPONSE, item.Type, "PA-DATA type");
            fixture.Bytes("pa-data"u8, item.Value, "PA-DATA value");
        }
    }

    private static void CheckProtectedBody(Fixture fixture, ProtectedMessageBody body, bool populated)
    {
        fixture.Bytes("krb5data"u8, body.Data, "user data");
        fixture.Equal(populated ? SampleTime : null, body.Timestamp, "timestamp");
        fixture.Equal(populated ? 123456 : null, body.Microseconds, "microseconds");
        fixture.Equal(populated ? 17L : null, body.SequenceNumber, "sequence number");
        CheckAddress(fixture, body.Sender, "sender");
        if (populated)
            CheckAddress(fixture, body.Recipient, "recipient");
        else
            fixture.Equal(null, body.Recipient, "recipient");
    }

    private static void CheckTicket(Fixture fixture, Ticket ticket, string field)
    {
        fixture.Equal(5, ticket.Version, $"{field} version");
        fixture.Equal(Realm, ticket.Realm, $"{field} realm");
        CheckPrincipal(fixture, ticket.Service, $"{field} service");
        CheckEncryptedData(fixture, ticket.EncryptedPart, $"{field} encrypted part");
    }

    private static void CheckEncryptedData(Fixture fixture, EncryptedData? data, string field)
    {
        fixture.Equal<EncryptionType?>((EncryptionType)0, data?.Type, $"{field} type");
        fixture.Equal<uint?>(5, data?.KeyVersion, $"{field} key version");
        fixture.Bytes("krbASN.1 test message"u8, data?.Cipher ?? [], $"{field} ciphertext");
    }

    private static void CheckPrincipal(Fixture fixture, PrincipalName? principal, string field, bool present = true)
    {
        fixture.Equal(present ? PrincipalNameType.Principal : null, principal?.Type, $"{field} name type");
        fixture.Sequence(present ? ["hftsai", "extra"] : [], principal?.Components ?? [], $"{field} name components");
    }

    private static void CheckAddresses(Fixture fixture, IReadOnlyList<HostAddress> addresses, int count)
    {
        fixture.Equal(count, addresses.Count, "address count");
        foreach (var address in addresses)
            CheckAddress(fixture, address, "client address");
    }

    private static void CheckAddress(Fixture fixture, HostAddress? address, string field)
    {
        fixture.Equal<int?>(2, address?.Type, $"{field} address type");
        fixture.Bytes([0x12, 0xd0, 0x00, 0x23], address?.Address ?? [], $"{field} address");
    }

    private enum RequestBodyFields { Populated, AdditionalTickets, Service }

    private sealed class FixedClock : TimeProvider
    {
        private readonly DateTimeOffset _now;

        public FixedClock(DateTimeOffset now)
        {
            _now = now;
        }

        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed record Fixture
    {
        public string Name { get; init; }
        public byte[] Input { get; init; }
        public byte[] Output { get; init; }

        public Fixture(string Name, byte[] Input, byte[] Output)
        {
            this.Name = Name;
            this.Input = Input;
            this.Output = Output;
        }

        public void Deconstruct(out string Name, out byte[] Input, out byte[] Output)
        {
            Name = this.Name;
            Input = this.Input;
            Output = this.Output;
        }

        internal void Equal<T>(T expected, T actual, string field)
        {
            if (!EqualityComparer<T>.Default.Equals(expected, actual))
                throw new InvalidOperationException($"{Name} {field} expected '{expected}', received '{actual}'.");
        }

        internal void Sequence<T>(IEnumerable<T> expected, IEnumerable<T> actual, string field)
        {
            if (!expected.SequenceEqual(actual))
                throw new InvalidOperationException($"{Name} {field} expected [{string.Join(", ", expected)}], received [{string.Join(", ", actual)}].");
        }

        internal void Bytes(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string field)
        {
            if (!expected.SequenceEqual(actual))
                throw new InvalidOperationException($"{Name} {field} expected {Convert.ToHexString(expected)}, received {Convert.ToHexString(actual)}.");
        }
    }
}
