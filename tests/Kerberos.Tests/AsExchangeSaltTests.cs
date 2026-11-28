using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Smb.Kerberos;
using static Smb.Kerberos.KerberosIana.KeyUsage;
using static Smb.Kerberos.KerberosIana.PreauthenticationType;

public static class AsExchangeSaltTests
{
    private const string Realm = "PA.TEST";
    private const string Username = "alice";
    private const string Password = "fixture-pässword";
    private static readonly DateTimeOffset Now = new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero);

    [Fact]
    public static async Task MatchesPasswordSaltsAndFallbacksAsync()
    {
        var reference = Path.Combine(AppContext.BaseDirectory, "Reference");
        foreach (var line in File.ReadLines(Path.Combine(reference, "as-exchange-salts.txt")))
        {
            var fields = line.Split(' ');
            var type = (EncryptionType)int.Parse(fields[0], CultureInfo.InvariantCulture);
            var saltCase = fields[1];
            var hint = new PreauthenticationData(int.Parse(fields[2], CultureInfo.InvariantCulture), Convert.FromHexString(fields[3]));
            var profile = KerberosCryptography.GetProfile(type);
            uint? iterations = profile.DefaultIterations != 0 && saltCase != "absent" ? 4097u : null;
            var textSalt = saltCase switch
            {
                "binary" => null,
                "text" => "test.Žąsis💡",
                "absent" => Realm + Username,
                "empty" => string.Empty,
                _ => throw new InvalidOperationException($"Unknown salt fixture {saltCase}."),
            };

            byte[] binarySalt = [0, 0xff];
            var key = textSalt is null
                ? DeriveFixtureKey(profile, binarySalt, iterations)
                : KerberosCryptography.StringToKey(type, Password, textSalt, iterations);
            try
            {
                if (!SHA256.HashData(key.Value).AsSpan().SequenceEqual(Convert.FromHexString(fields[4])))
                    throw new InvalidOperationException("The fixture key differs from pinned gokrb5 StringToKey.");

                var configuration = new KerberosConfiguration
                {
                    Defaults = new KerberosLibraryDefaults
                    {
                        DefaultRealm = Realm, NoAddresses = true,
                        DefaultInitialTicketEncryptionTypes = [profile.Name], DefaultServiceTicketEncryptionTypes = [profile.Name],
                    },
                };
                var transport = new FixtureKdc(hint, key);
                var options = new KerberosClientOptions
                {
                    AutoRenewTickets = false, DisablePaFxFast = true, Transport = transport, TimeProvider = new FixedClock(),
                };
                await using var client = KerberosClient.WithPassword(Username, Realm, Password, configuration, options);
                var exchange = await client.AsExchangeAsync(client.CreateAsRequest());
                if (transport.RequestCount != 2)
                    throw new InvalidOperationException("Expected an AS request and an encrypted timestamp retry.");
                if (exchange.ReplyMetadata is not { HasPreauthentication: false, StartTime: null, RenewUntil: null } metadata ||
                    metadata.Nonce != exchange.Request.Body.Nonce || metadata.AuthTime != Now)
                    throw new InvalidOperationException("The AS exchange did not preserve the decoded metadata and optional fields.");
                var (request, reply) = exchange;
                var envelope = new KdcExchangeResult(request, reply);
                if (envelope.ReplyMetadata is not null || envelope != exchange || envelope.GetHashCode() != exchange.GetHashCode())
                    throw new InvalidOperationException("The exchange envelope did not preserve constructor and equality behavior.");

                await using var verifier = KerberosClient.WithPassword(Username, Realm, Password, configuration, options);
                verifier.VerifyAsReply(exchange.Request, exchange.Reply with { Preauthentication = [hint] });
                if (hint.Type == PA_ETYPE_INFO && saltCase != "absent")
                {
                    var salt = textSalt is null ? binarySalt : Encoding.UTF8.GetBytes(textSalt);
                    verifier.VerifyAsReply(exchange.Request, exchange.Reply with { Preauthentication = [new PreauthenticationData(PA_PW_SALT, salt)] });
                }
                if (transport.RequestCount != 2 || verifier.GetSessionTimes(Realm) is not null)
                    throw new InvalidOperationException("Offline verification exchanged a message or stored a session.");

                if (type == EncryptionType.Aes256CtsHmacSha384 && saltCase == "absent")
                {
                    var passwordKdc = new FixtureKdc(hint, key);
                    await using var changing = KerberosClient.WithPassword(Username, Realm, Password,
                        configuration, options with { Transport = passwordKdc });
                    try
                    {
                        await changing.ChangePasswordAsync("fixture-replacement");
                        throw new InvalidOperationException("Expected the pinned password-change subkey size failure.");
                    }
                    catch (KerberosException error) when (passwordKdc.RequestCount == 2 &&
                        error.Code == KerberosErrorCode.BadIntegrity && error.Message.Contains("24 bytes", StringComparison.Ordinal))
                    {
                        // The AS exchange succeeded. The pinned factory fails before contacting the password server.
                    }
                }
            }
            catch (Exception error)
            {
                throw new InvalidOperationException($"AS salt fixture failed for {profile.Name}, PA-DATA {hint.Type}, {saltCase} salt.", error);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key.Value);
            }
        }
    }

    private static EncryptionKey DeriveFixtureKey(EncryptionProfile profile, byte[] salt, uint? iterations)
    {
        var type = profile.Type;
        if (type == EncryptionType.Rc4Hmac)
            return KerberosCryptography.StringToKey(type, Password, string.Empty);

        byte[] seed;
        if (type == EncryptionType.Des3CbcSha1)
        {
            byte[] input = [.. Encoding.UTF8.GetBytes(Password), .. salt];
            seed = KerberosCryptography.RandomToKey(type, KerberosCryptography.NFold(input, profile.SeedSize));
            CryptographicOperations.ZeroMemory(input);
        }
        else
        {
            if (profile.Hash != HashAlgorithmName.SHA1)
                salt = [.. Encoding.ASCII.GetBytes(profile.Name), 0, .. salt];
            var count = iterations is uint supplied ? checked((int)supplied) : profile.DefaultIterations;
            seed = Rfc2898DeriveBytes.Pbkdf2(Password, salt, count, profile.Hash, profile.KeySize);
        }

        try { return new EncryptionKey(type, KerberosCryptography.DeriveKey(type, seed, "kerberos"u8)); }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class FixtureKdc : IKdcTransport
    {
        private readonly PreauthenticationData _hint;
        private readonly EncryptionKey _key;

        internal int RequestCount { get; private set; }

        public FixtureKdc(PreauthenticationData hint, EncryptionKey key)
        {
            _hint = hint;
            _key = key;
        }

        public ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> encoded, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var request = KdcRequest.Decode(encoded);
            var body = request.Body;
            var service = body.Service!;
            if (realm != Realm || request.Type != KdcRequestType.Authentication || !body.EncryptionTypes.Contains(_key.Type))
                throw new InvalidOperationException("Unexpected AS request at the fixture KDC.");
            if (++RequestCount == 1)
            {
                if (request.Preauthentication.Any(item => item.Type == PA_ENC_TIMESTAMP))
                    throw new InvalidOperationException("The initial request already has an encrypted timestamp.");

                var error = new KerberosErrorMessage(KerberosErrorCode.PreauthenticationRequired, Now, 0, realm, service)
                {
                    Data = PreauthenticationData.EncodeSequence([_hint]),
                };
                return ValueTask.FromResult(error.Encode());
            }

            var timestamp = EncryptedData.Decode(request.Preauthentication.Single(item => item.Type == PA_ENC_TIMESTAMP).Value);
            if (timestamp.Type != _key.Type)
                throw new InvalidOperationException("The client used a different timestamp enctype.");
            var plaintext = KerberosCryptography.Decrypt(timestamp, _key, AS_REQ_PA_ENC_TIMESTAMP);
            try
            {
                // The triple DES profile pads the DER plaintext to a cipher block.
                var reader = new AsnReader(plaintext, AsnEncodingRules.DER);
                if (PreauthenticationTimestamp.Decode(reader.ReadEncodedValue()) != new PreauthenticationTimestamp(Now))
                    throw new InvalidOperationException("Unexpected encrypted timestamp.");
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); }

            var sessionKey = KerberosCryptography.GenerateKey(_key.Type);
            try
            {
                var part = new KdcReplyPart(sessionKey, body.Nonce, default, Now, Now.AddHours(1), realm, service);
                var ticket = new Ticket(5, realm, service, new EncryptedData(_key.Type, 1, [1, 2, 3]));
                var replyPart = part.Encode();
                try
                {
                    var reply = new KdcReply(request.Type, realm, body.Client!, ticket,
                        KerberosCryptography.Encrypt(replyPart, _key, AS_REP_ENCPART));
                    return ValueTask.FromResult(reply.Encode());
                }
                finally { CryptographicOperations.ZeroMemory(replyPart); }
            }
            finally { CryptographicOperations.ZeroMemory(sessionKey.Value); }
        }
    }
}
