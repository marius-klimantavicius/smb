using System.Text.Json;
using Smb.Kerberos;

public sealed class ConfigurationConsumerTests
{
    [Fact]
    public static async Task CheckConfiguredHostsAsync()
    {
        string[] kdcs = ["MiXeD.Kdc.:kerberos", "padded.test:00088", "portless.test", "padded.test:00088", "[2001:db8::7]:00488"];
        string[] passwords = ["Password.Test.:kpasswd ", "padded.test:00464", "Portless.Test", "2001:db8::8", ""];

        var first = new KerberosRealmConfiguration("DUP.TEST") { Kdcs = ["ignored-kdc.test"], PasswordServers = passwords };
        var last = new KerberosRealmConfiguration("DUP.TEST") { Kdcs = kdcs, PasswordServers = ["ignored-password.test"] };
        var configuration = new KerberosConfiguration
        {
            Defaults = new KerberosLibraryDefaults { DefaultRealm = "DUP.TEST" },
            Realms = [first, last, new KerberosRealmConfiguration("dup.test") { Kdcs = ["case-sensitive.test"] }],
        };

        var kdcHosts = await configuration.GetKdcHostsAsync(null, tcp: true);
        var passwordHosts = await configuration.GetPasswordHostsAsync("DUP.TEST", tcp: false);
        CheckSequence(kdcs.Order(StringComparer.Ordinal), kdcHosts.Order(StringComparer.Ordinal), "configured KDC strings");
        CheckSequence(passwords.Order(StringComparer.Ordinal), passwordHosts.Order(StringComparer.Ordinal), "configured password strings");
        CheckSequence(kdcHosts.Reverse(), last.Kdcs, "published KDC order");
        CheckSequence(passwordHosts.Reverse(), first.PasswordServers, "published password order");
        CheckSequence(["ignored-kdc.test"], first.Kdcs, "first matching realm KDCs");
        CheckSequence(["ignored-password.test"], last.PasswordServers, "last matching realm password servers");
        CheckSequence(["case-sensitive.test"], await configuration.GetKdcHostsAsync("dup.test", tcp: false), "ordinal realm match");

        var single = new KerberosConfiguration { Realms = [new KerberosRealmConfiguration("DIRECT.TEST") { Kdcs = ["Direct.Kdc"], PasswordServers = ["Direct.Password"] }], };
        CheckSequence(["Direct.Kdc"], await single.GetKdcHostsAsync("DIRECT.TEST", tcp: true), "direct portless KDC");
        CheckSequence(["Direct.Password"], await single.GetPasswordHostsAsync("DIRECT.TEST", tcp: true), "direct portless password server");
        CheckSequence([new KerberosEndpoint("Direct.Kdc", 88)], await single.GetKdcEndpointsAsync("DIRECT.TEST", tcp: true), "typed KDC port default");
        CheckSequence([new KerberosEndpoint("Direct.Password", 464)], await single.GetPasswordEndpointsAsync("DIRECT.TEST", tcp: true), "typed password port default");
    }

    [Fact]
    public static async Task CheckParsedHostsAsync()
    {
        var configuration = KerberosConfiguration.Parse("""
            [libdefaults]
            default_realm = PARSED.TEST
            [realms]
            PARSED.TEST = {
                kdc = Parsed.Kdc
                kdc = Marked.Kdc:kdc *
                kdc = ignored.test
                admin_server = [2001:db8::10]:kadmin
                admin_server = Parsed.Admin
            }
            EXPLICIT.TEST = {
                kpasswd_server = Parsed.Password
            }
            """);

        var kdcHosts = await configuration.GetKdcHostsAsync("", tcp: false);
        CheckSequence(["Marked.Kdc:kdc ", "Parsed.Kdc:88"], kdcHosts.Order(StringComparer.Ordinal), "parsed KDC strings");
        CheckSequence(["Parsed.Password"], await configuration.GetPasswordHostsAsync("EXPLICIT.TEST", tcp: true), "parsed explicit password string");

        var passwordHosts = await configuration.GetPasswordHostsAsync("PARSED.TEST", tcp: true);
        CheckSequence(["Parsed.Admin:464", "[2001:464"], passwordHosts.Order(StringComparer.Ordinal), "parsed admin defaults");

        using var json = JsonDocument.Parse(configuration.ToJson());
        var stored = json.RootElement.GetProperty("Realms")[0].GetProperty("KPasswdServer").EnumerateArray();
        CheckSequence(passwordHosts.Reverse(), stored.Select(value => value.GetString()!), "parsed admin JSON order");

        var typed = await configuration.GetPasswordEndpointsAsync("PARSED.TEST", tcp: true);
        CheckSequence([new KerberosEndpoint("2001:db8::10", 464), new KerberosEndpoint("Parsed.Admin", 464)], typed.OrderBy(endpoint => endpoint.Host, StringComparer.Ordinal), "typed parsed admin defaults");
    }

    [Fact]
    public static async Task CheckDirectAdminFallbackAsync()
    {
        var configuration = new KerberosConfiguration
        {
            Realms = [new KerberosRealmConfiguration("ADMIN.TEST")
            {
                AdminServers = ["MiXeD.Admin.:kadmin", "padded.test:00749", "empty.test:", "zero.test:0", ":arbitrary",
                    "[2001:db8::1%eth0]:kadmin", "[Bracketed.Host]:p", "portless", "2001:db8::2", "[::1]", "[broken:749", "bad.test:749]"],
            }],
        };
        var before = configuration.ToJson();
        var hosts = await configuration.GetPasswordHostsAsync("ADMIN.TEST", tcp: false);
        CheckSequence(["2001:db8::1%eth0:464", ":464", "Bracketed.Host:464", "MiXeD.Admin.:464", "empty.test:464", "padded.test:464", "zero.test:464"], hosts.Order(StringComparer.Ordinal), "direct admin defaults");

        var endpoints = await configuration.GetPasswordEndpointsAsync("ADMIN.TEST", tcp: false);
        CheckSequence(["Bracketed.Host:464", "MiXeD.Admin.:464", "[2001:db8::1%eth0]:464", "empty.test:464",
            "padded.test:464", "zero.test:464"], endpoints.Select(endpoint => endpoint.ToString()).Order(StringComparer.Ordinal),
            "typed direct admin defaults");
        if (configuration.ToJson() != before)
            throw new InvalidOperationException("Direct admin fallback changed the configuration.");
    }

    [Fact]
    public static async Task CheckMissingHostsAsync()
    {
        var configuration = new KerberosConfiguration
        {
            Defaults = new KerberosLibraryDefaults { DefaultRealm = "DUP.TEST" },
            Realms =
            [
                new KerberosRealmConfiguration("DUP.TEST") { Kdcs = ["ignored-kdc.test"], AdminServers = ["portless", "[::1]", "invalid[.test:749"] },
                new KerberosRealmConfiguration("DUP.TEST") { PasswordServers = ["ignored-password.test"] },
                new KerberosRealmConfiguration("") { PasswordServers = ["empty-realm.test"] },
            ],
        };
        await CheckMissingAsync(configuration.GetKdcHostsAsync("", tcp: false), "no KDCs defined in configuration for realm DUP.TEST");
        await CheckMissingAsync(configuration.GetKdcHostsAsync("MISSING.TEST", tcp: true), "no KDCs defined in configuration for realm MISSING.TEST");
        await CheckMissingAsync(configuration.GetPasswordHostsAsync("DUP.TEST", tcp: true), "no kpasswd or kadmin defined in configuration for realm DUP.TEST");
        await CheckMissingAsync(configuration.GetPasswordHostsAsync("MISSING.TEST", tcp: true), "no kpasswd or kadmin defined in configuration for realm MISSING.TEST");
        CheckSequence(["empty-realm.test"], await configuration.GetPasswordHostsAsync("", tcp: true), "explicit empty password realm");
    }

    private static async Task CheckMissingAsync(ValueTask<IReadOnlyList<string>> lookup, string message)
    {
        try
        {
            await lookup;
        }
        catch (KerberosException ex) when (ex.Code == KerberosErrorCode.Generic && ex.Message == message)
        {
            return;
        }

        throw new InvalidOperationException($"Expected configuration lookup failure '{message}'.");
    }

    private static void CheckSequence<T>(IEnumerable<T> expected, IEnumerable<T> actual, string context)
    {
        if (!expected.SequenceEqual(actual))
            throw new InvalidOperationException($"Unexpected {context}. Expected [{string.Join(", ", expected)}], got [{string.Join(", ", actual)}].");
    }
}
