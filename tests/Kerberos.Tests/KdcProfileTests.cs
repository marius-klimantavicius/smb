using System.Security.Cryptography;
using Smb.Kerberos;

internal static class KdcProfileTests
{
    internal static async Task RunAsync(string endpoint, string realm, string username, string password,
        string clientKeytabPath, string serviceKeytabPath, string service)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        Keytab clientKeytab = Keytab.Load(clientKeytabPath);
        Keytab serviceKeytab = Keytab.Load(serviceKeytabPath);
        var acceptor = new KerberosService(serviceKeytab);
        foreach (EncryptionType id in new[]
        {
            EncryptionType.Des3CbcSha1, EncryptionType.Aes128CtsHmacSha1, EncryptionType.Aes256CtsHmacSha1,
            EncryptionType.Aes128CtsHmacSha256, EncryptionType.Aes256CtsHmacSha384, EncryptionType.Rc4Hmac
        })
        {
            EncryptionProfile profile = KerberosCryptography.GetProfile(id);
            var configuration = new KerberosConfiguration
            {
                Defaults = new()
                {
                    DefaultRealm = realm, UdpPreferenceLimit = 1, NoAddresses = true,
                    DefaultInitialTicketEncryptionTypes = [profile.Name], DefaultServiceTicketEncryptionTypes = [profile.Name]
                },
                Realms = [new(realm) { Kdcs = [endpoint] }]
            };

            foreach (bool usingKeytab in new[] { false, true })
            {
                await using var client = usingKeytab
                    ? KerberosClient.WithKeytab(username, realm, clientKeytab, configuration)
                    : KerberosClient.WithPassword(username, realm, password, configuration);
                await client.LoginAsync(deadline.Token);
                KerberosClientContext context = await client.CreateSpnegoTokenAsync(service, cancellationToken: deadline.Token);
                KerberosAcceptance acceptance = acceptor.Accept(context.Token);
                try
                {
                    if (context.SessionKey.Type != id || acceptance.Username != username || acceptance.Realm != realm ||
                        !CryptographicOperations.FixedTimeEquals(context.SessionKey.Value, acceptance.SessionKey))
                        throw new InvalidOperationException($"Unexpected {profile.Name} Kerberos exchange result.");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(context.SessionKey.Value);
                    CryptographicOperations.ZeroMemory(acceptance.SessionKey);
                }
                Console.WriteLine($"{profile.Name} {(usingKeytab ? "keytab" : "password")} AS, TGS, and service validation passed.");
            }
        }
    }
}
