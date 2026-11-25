using System.Net;
using System.Security.Cryptography;
using Smb.Kerberos;

internal static class KerberosServiceTests
{
    private static readonly TimeSpan Skew = TimeSpan.FromSeconds(1);

    internal static async Task RunLiveAsync(KerberosClient client, Keytab keytab, string spn, string username, string realm)
    {
        KerberosClientContext ordinary = await client.CreateSpnegoTokenAsync(spn, wrapSpnego: false);
        KerberosClientContext withSubkey = await client.CreateSpnegoTokenAsync(spn, useSubkey: true, wrapSpnego: false);
        string servicePrincipal = PrincipalName.Parse(spn).Name.ToString();
        KerberosServiceTicket ticket = await client.GetCachedTicketAsync(servicePrincipal)
            ?? throw new InvalidOperationException($"Expected an issued service ticket for {spn}.");
        try
        {
            ApplicationRequest request = CheckContext(ordinary, ticket, servicePrincipal, useSubkey: false);
            ApplicationRequest subkeyRequest = CheckContext(withSubkey, ticket, servicePrincipal, useSubkey: true);
            var options = new KerberosServiceOptions
            {
                ClientAddress = IPAddress.Loopback,
                RequireValidPac = false,
                TimeProvider = new FixedClock(ordinary.Authenticator.Time),
                MaxClockSkew = Skew
            };

            var defaultService = new KerberosService(keytab, options);
            CheckIdentity(defaultService.Verify(request), username, realm, ticket.EndTime);
            ExpectError(KerberosErrorCode.Repeat, () => defaultService.Verify(request));
            var explicitService = new KerberosService(keytab, options with
            {
                KeytabPrincipal = servicePrincipal,
                TimeProvider = new FixedClock(withSubkey.Authenticator.Time)
            });
            CheckIdentity(explicitService.Verify(subkeyRequest), username, realm, ticket.EndTime);
            var wrongPrincipal = new KerberosService(keytab, options with { KeytabPrincipal = "foo" });
            ExpectError(KerberosErrorCode.NoKey, () => wrongPrincipal.Verify(request), "Looking for \"foo\" realm");

            CheckAt(KerberosErrorCode.ClockSkew, ordinary.Authenticator.Time.Add(Skew).AddSeconds(1));
            CheckAt(KerberosErrorCode.TicketNotYetValid, ticket.StartTime.Subtract(Skew).AddSeconds(-1));
            CheckAt(KerberosErrorCode.TicketExpired, ticket.EndTime.Add(Skew).AddSeconds(1));

            void CheckAt(KerberosErrorCode code, DateTimeOffset now)
            {
                var service = new KerberosService(keytab, options with { TimeProvider = new FixedClock(now) });
                ExpectError(code, () => service.Verify(request));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ordinary.SessionKey.Value);
            CryptographicOperations.ZeroMemory(withSubkey.SessionKey.Value);
            CryptographicOperations.ZeroMemory(ticket.SessionKey.Value);
        }
    }

    private static ApplicationRequest CheckContext(KerberosClientContext context, KerberosServiceTicket ticket,
        string service, bool useSubkey)
    {
        ApplicationRequest request = SpnegoNegotiationTests.CheckApplicationToken(context.Token, service,
            ticket.Ticket.Realm, ticket.SessionKey.Type);
        int keySize = KerberosCryptography.GetProfile(ticket.SessionKey.Type).KeySize;
        KerberosAuthenticator authenticator = context.Authenticator;
        bool hasExpectedSubkey = authenticator.Subkey is { } subkey &&
            subkey.Type == ticket.SessionKey.Type && subkey.Value.Length == keySize &&
            subkey.Value.AsSpan().IndexOfAnyExcept((byte)0) >= 0;
        if (authenticator.Checksum?.Type != 32771 || !authenticator.Client.Matches(ticket.Client) ||
            authenticator.Realm != ticket.ClientRealm || authenticator.SequenceNumber is < 0 or > 0x3fffffff ||
            authenticator.Microseconds != authenticator.Time.Ticks % TimeSpan.TicksPerSecond / TimeSpan.TicksPerMicrosecond ||
            (useSubkey ? !hasExpectedSubkey : authenticator.Subkey is not null))
            throw new InvalidOperationException("Unexpected SPNEGO application authenticator metadata.");
        return request;
    }

    private static void CheckIdentity(KerberosAcceptance accepted, string username, string realm, DateTimeOffset endTime)
    {
        try
        {
            if (accepted.Username != username || accepted.Realm != realm || accepted.ValidUntil != endTime ||
                accepted.Credentials is not { Authenticated: true } credentials ||
                credentials.Username != username || credentials.Realm != realm || credentials.ValidUntil != endTime)
                throw new InvalidOperationException("The service returned unexpected authenticated identity metadata.");
        }
        finally { CryptographicOperations.ZeroMemory(accepted.SessionKey); }
    }

    private static void ExpectError(KerberosErrorCode code, Func<KerberosAcceptance> verify, string? message = null)
    {
        try { CryptographicOperations.ZeroMemory(verify().SessionKey); }
        catch (KerberosException exception) when (exception.Code == code &&
            (message is null || exception.Message.Contains(message, StringComparison.Ordinal)))
        {
            return;
        }
        throw new InvalidOperationException($"Expected service verification to reject the request with {code}.");
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
