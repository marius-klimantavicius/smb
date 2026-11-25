using System.Security.Cryptography;
using Smb.Authentication;
using Smb.Kerberos;
using Smb.Server;

internal static class KerberosAdapterTests
{
    internal static async Task VerifyPartialPacPolicyAsync()
    {
        static string Setting(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException($"Missing Kerberos SMB fixture setting {name}.");

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        string realm = Setting("KERBEROS_TEST_REALM");
        string username = Setting("KERBEROS_TEST_USERNAME");
        string service = Setting("KERBEROS_TEST_SERVICE");
        Keytab keytab = Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB"));
        KerberosConfiguration configuration = new()
        {
            Defaults = new() { DefaultRealm = realm, UdpPreferenceLimit = 1 },
            Realms = [new(realm) { Kdcs = [Setting("KERBEROS_TEST_KDC")] }]
        };

        await using var client = KerberosClient.WithPassword(username, realm, Setting("KERBEROS_TEST_PASSWORD"), configuration);
        var first = await client.CreateSpnegoTokenAsync(service, cancellationToken: deadline.Token);
        AcceptResult accepted = await KerberosAuthentication.CreateFactory(keytab)().AcceptAsync(first.Token, deadline.Token);
        try
        {
            if (accepted.Identity?.Username != username || accepted.SessionKey is null ||
                !CryptographicOperations.FixedTimeEquals(accepted.SessionKey, first.SessionKey.Value))
                throw new InvalidOperationException("Default SMB PAC policy failed a valid service exchange with a partial PAC.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(first.SessionKey.Value);
            if (accepted.SessionKey is not null)
                CryptographicOperations.ZeroMemory(accepted.SessionKey);
        }

        var second = await client.CreateSpnegoTokenAsync(service, cancellationToken: deadline.Token);
        try
        {
            await KerberosAuthentication.CreateFactory(keytab, new() { RequireValidPac = true })()
                .AcceptAsync(second.Token, deadline.Token);
            throw new InvalidOperationException("The explicitly strict SMB PAC policy accepted an invalid PAC.");
        }
        catch (LogonFailedException)
        {
        }
        finally { CryptographicOperations.ZeroMemory(second.SessionKey.Value); }
    }
}
