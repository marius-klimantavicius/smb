using System.Security.Cryptography;
using Smb.Kerberos;
using static Smb.Kerberos.KerberosIana.PreauthenticationType;

string realm = Setting("KERBEROS_TEST_REALM");
string username = Setting("KERBEROS_TEST_USERNAME");
string password = Setting("KERBEROS_TEST_PASSWORD");
string spn = Setting("KERBEROS_TEST_SERVICE");
var (service, _) = PrincipalName.Parse(spn);
var clientKeytab = Keytab.Load(Setting("KERBEROS_TEST_CLIENT_KEYTAB"));
var serviceKeytab = Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB"));
var acceptor = new KerberosService(serviceKeytab, new() { RequireValidPac = true });
var configuration = new KerberosConfiguration
{
    Defaults = new() { DefaultRealm = realm, DnsLookupKdc = false, NoAddresses = true, UdpPreferenceLimit = 1 },
    Realms = [new(realm) { Kdcs = [Setting("KERBEROS_TEST_KDC")] }]
};
var offline = new KerberosConfiguration { Defaults = configuration.Defaults };
var options = new KerberosClientOptions { AutoRenewTickets = false };
using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));

foreach (bool withKeytab in new[] { false, true })
{
    string mode = withKeytab ? "keytab" : "password";
    using var client = CreateClient(configuration, withKeytab);
    using var verifier = CreateClient(offline, withKeytab);

    KdcExchangeResult authentication = await client.AsExchangeAsync(client.CreateAsRequest(), cancellationToken: deadline.Token);
    KdcReply asReply = authentication.Reply;
    Require(asReply.Client.ToString() == username && asReply.ClientRealm == realm, "AS client identity");
    Require(asReply.Ticket.Service.ToString() == $"krbtgt/{realm}" && asReply.Ticket.Realm == realm, "TGT identity");
    var timestamp = authentication.Request.Preauthentication.Single(item => item.Type == PA_ENC_TIMESTAMP);
    Console.WriteLine($"{mode} AS client={asReply.Client}@{asReply.ClientRealm} tgt={asReply.Ticket.Service}@{asReply.Ticket.Realm} " +
        $"timestamp={Enctype(EncryptedData.Decode(timestamp.Value).Type)} reply={Enctype(asReply.EncryptedPart.Type)} " +
        $"tgt-ticket={Enctype(asReply.Ticket.EncryptedPart.Type)}");

    verifier.VerifyAsReply(authentication.Request, asReply);
    Require(verifier.GetSessionTimes(realm) is null, "offline verification leaves the client without a session");
    Console.WriteLine($"{mode} VerifyAsReply passed with a fresh offline verifier");

    KdcExchangeResult grant = await client.TgsExchangeAsync(client.CreateTgsRequest(service, realm), cancellationToken: deadline.Token);
    KdcReply tgsReply = grant.Reply;
    Require(tgsReply.Client.ToString() == username && tgsReply.ClientRealm == realm, "TGS client identity");
    Require(tgsReply.Ticket.Service.Matches(service) && tgsReply.Ticket.Realm == realm, "TGS service identity");
    KerberosClientContext initiator = await client.CreateSpnegoTokenAsync(spn, cancellationToken: deadline.Token);
    try
    {
        KerberosAcceptance accepted = acceptor.Accept(initiator.Token);
        try
        {
            Require(accepted.Username == username && accepted.Realm == realm &&
                accepted.Credentials is { Authenticated: true } credentials &&
                credentials.Username == username && credentials.Realm == realm, "accepted client identity");
            Require(accepted.Pac is not null, "PAC validation");
            Require(CryptographicOperations.FixedTimeEquals(initiator.SessionKey.Value, accepted.SessionKey), "matching session keys");
            Console.WriteLine($"{mode} TGS service={tgsReply.Ticket.Service}@{tgsReply.Ticket.Realm} " +
                $"tgt-session={Enctype(tgsReply.EncryptedPart.Type)} service-ticket={Enctype(tgsReply.Ticket.EncryptedPart.Type)} " +
                $"service-session={Enctype(initiator.SessionKey.Type)}");
            Console.WriteLine($"{mode} SPNEGO accepted {accepted.Username}@{accepted.Realm} with service keytab and PAC verification");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(accepted.SessionKey);
        }
    }
    finally
    {
        CryptographicOperations.ZeroMemory(initiator.SessionKey.Value);
    }
}

KerberosClient CreateClient(KerberosConfiguration config, bool withKeytab) => withKeytab
    ? KerberosClient.WithKeytab(username, realm, clientKeytab, config, options)
    : KerberosClient.WithPassword(username, realm, password, config, options);

static string Enctype(EncryptionType type) => $"{KerberosCryptography.GetProfile(type).Name}({(int)type})";

static string Setting(string name) => Environment.GetEnvironmentVariable(name)
    ?? throw new InvalidOperationException($"Missing {name}.");

static void Require(bool condition, string check)
{
    if (!condition)
        throw new InvalidOperationException($"Failed check for {check}.");
}
