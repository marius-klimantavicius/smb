using Smb.Authentication;
using Smb.Client;
using Smb.Kerberos;

public sealed class KerberosShareTests
{
    [Fact]
    [Trait("Category", "Integration")]
    public static async Task ReadSignedUncFileWithWindowsIdentity()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Requires Windows Kerberos.");
            return;
        }

        var path = Environment.GetEnvironmentVariable("SMB_CLIENT_WINDOWS_UNC");
        Assert.SkipWhen(path is null, "Requires a non-empty file readable by the current Windows identity.");

        using var credentials = new WindowsKerberosInitiator();
        var dialer = new Dialer { Initiator = credentials, Negotiator = new Negotiator { RequireMessageSigning = true } };
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var file = await dialer.OpenUncAsync(path, cancellationToken: timeout.Token);
        Assert.Equal(1, await file.ReadAsync(new byte[1], timeout.Token));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public static async Task ReadUncFileWithKeytab()
    {
        var path = Environment.GetEnvironmentVariable("SMB_CLIENT_KEYTAB_UNC");
        Assert.SkipWhen(path is null, "Requires a non-empty file on the Kerberos SMB share.");

        var realm = Required("KERBEROS_TEST_REALM");
        var config = new KerberosConfiguration
        {
            Defaults = new KerberosLibraryDefaults { DefaultRealm = realm, UdpPreferenceLimit = 1, NoAddresses = true },
            Realms = [new KerberosRealmConfiguration(realm) { Kdcs = [Required("KERBEROS_TEST_KDC")] }],
        };
        await using var kerberos = KerberosClient.WithKeytab(Required("KERBEROS_TEST_USERNAME"), realm, Keytab.Load(Required("KERBEROS_TEST_CLIENT_KEYTAB")), config);
        var dialer = new Dialer { Initiator = new KerberosInitiator(kerberos), Negotiator = new Negotiator { RequireMessageSigning = true } };
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var port = int.Parse(Environment.GetEnvironmentVariable("SMB_CLIENT_PORT") ?? "445");

        await using var file = await dialer.OpenUncAsync(path, port, timeout.Token);
        Assert.Equal(1, await file.ReadAsync(new byte[1], timeout.Token));

        static string Required(string name) => Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException($"Missing {name}.");
    }
}
