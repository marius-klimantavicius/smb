using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using Smb.Authentication;
using Smb.Kerberos;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;

namespace Smb.Host;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        const string help = """
Usage
  dotnet run --project src/Smb.Host -- MODE [OPTIONS]

Modes
  localdisk     Export a local directory using the guest NTLM account.
  ntlm-auth     Export a local directory using local NTLM accounts.
  encrypted     Require SMB 3 transport encryption.
  multi-share   Export the directories specified by --docs, --media, and --scratch.
  mem-backend   Serve the in-memory filesystem.
  custom-auth   Read NTLM credentials from a JSON array using --users.
  kerberos-auth Serve a service principal using a Kerberos keytab.
  windows-kerberos-auth
                Accept domain Kerberos tickets using the Windows service identity.
  samba-kerberos-auth
                Serve a Samba or Active Directory principal using its exported keytab.

Options
  --addr ADDRESS          TCP listen address in host:port form, default :445
  --dir DIRECTORY         Share root, default /tmp/smbshare
  --database FILE         Store a single share in a SQLite database instead of --dir
  --share NAME            Share name, default share
  --domain DOMAIN         NTLM domain, default WORKGROUP
  --server-name NAME      NTLM server name, default FILESRV
  --user USER             Configure an account with its password in SMB_PASSWORD
  --users FILE            JSON credentials, default users.json in custom-auth mode
  --require-signing       Require SMB message signing
  --require-encryption    Require SMB 3 transport encryption
  --dialect HEX           Maximum SMB dialect, default 0302
  --keytab FILE           Service keytab file
  --spn PRINCIPAL         Override the ticket principal when choosing a keytab entry
  --no-pac                Skip PAC verification and group lookup
  --docs DIRECTORY        Documents root for multi-share
  --media DIRECTORY       Media root for multi-share
  --scratch DIRECTORY     Scratch root for multi-share
""";

        if (args.Length == 0 || args[0].Split('=', 2)[0] is "-h" or "--h" or "-help" or "--help")
        {
            Console.WriteLine(help);
            return 0;
        }

        var mode = args[0];
        if (mode is not ("localdisk" or "ntlm-auth" or "encrypted" or "multi-share" or "mem-backend" or "custom-auth" or "kerberos-auth" or "samba-kerberos-auth" or "windows-kerberos-auth"))
        {
            await Console.Error.WriteLineAsync($"Unknown mode '{mode}'.");
            return 1;
        }

        HostOptions? settings;
        try
        {
            settings = HostOptions.Parse(args.AsSpan(1));
        }
        catch (ArgumentException error)
        {
            await Console.Error.WriteLineAsync(error.Message);
            await Console.Error.WriteLineAsync(help);
            return 2;
        }

        if (settings is null)
        {
            await Console.Error.WriteLineAsync(help);
            return 0;
        }

        try
        {
            string Get(string key, string fallback) => settings.GetValue(key) ?? fallback;

            AuthenticatorFactory? windowsAuthentication = null;
            if (mode == "windows-kerberos-auth")
            {
                if (!OperatingSystem.IsWindows())
                    throw new PlatformNotSupportedException("windows-kerberos-auth requires Windows.");

                windowsAuthentication = WindowsKerberosAuthenticator.CreateFactory();
            }

            var root = Get("dir", mode == "samba-kerberos-auth" ? "/srv/share" : "/tmp/smbshare");
            var shareName = Get("share", "share");
            if (settings.GetValue("database") is not null && (settings.GetValue("dir") is not null || mode is "multi-share" or "mem-backend"))
                throw new ArgumentException("--database requires a single disk share and cannot be combined with --dir.");

            using var database = settings.GetValue("database") is { } databasePath ? new SqliteBackend(databasePath) : null;
            var shares = mode switch
            {
                "mem-backend" => new[] { new DiskShare(shareName, new MemoryBackend()) },
                _ when database is not null => new[] { new DiskShare(shareName, database) },
                "multi-share" => new[]
                {
                    new DiskShare("documents", new LocalBackend(Get("docs", "/tmp/smb-docs"))),
                    new DiskShare("media", new LocalBackend(Get("media", "/tmp/smb-media"))),
                    new DiskShare("scratch", new LocalBackend(Get("scratch", "/tmp/smb-scratch"))),
                },
                _ => new[] { new DiskShare(shareName, new LocalBackend(root)) },
            };

            var serverName = Get("server-name", "FILESRV");
            AuthenticatorFactory authentication;
            if (windowsAuthentication is not null)
            {
                authentication = windowsAuthentication;
            }
            else if (mode is "kerberos-auth" or "samba-kerberos-auth")
            {
                var defaultKeytab = mode == "kerberos-auth" ? "/etc/krb5.keytab" : "/etc/krb5.smb.keytab";
                var spn = settings.GetValue("spn");
                authentication = KerberosAuthentication.CreateFactory(Keytab.Load(Get("keytab", defaultKeytab)),
                    new KerberosServiceOptions { KeytabPrincipal = spn is "" ? null : spn, DecodePac = !settings.IsEnabled("no-pac"), RequireValidPac = false });
            }
            else if (mode == "custom-auth" || settings.GetValue("users") is not null)
            {
                var json = await File.ReadAllTextAsync(Get("users", "users.json")).ConfigureAwait(false);
                authentication = NtlmServer.CreateFactory(FileCredentials.Parse(json), serverName);
            }
            else
            {
                var credentials = new MemoryCredentials();
                if (settings.GetValue("user") is { } user)
                {
                    var password = Environment.GetEnvironmentVariable("SMB_PASSWORD") ?? throw new ArgumentException("Set SMB_PASSWORD when using --user.");
                    credentials.Add(Get("domain", "WORKGROUP"), user, password);
                }
                else if (mode is "localdisk" or "mem-backend")
                {
                    credentials.Add("", "guest", "");
                    credentials.Add("WORKGROUP", "guest", "");
                }
                else
                {
                    credentials.Add("WORKGROUP", "alice", "secret");
                    if (mode == "ntlm-auth")
                        credentials.Add("WORKGROUP", "bob", "password123");
                }

                authentication = NtlmServer.CreateFactory(credentials, serverName);
            }

            using var stopping = new CancellationTokenSource();
            ConsoleCancelEventHandler onCancel = (_, e) =>
            {
                e.Cancel = true;
                stopping.Cancel();
            };
            Console.CancelKeyPress += onCancel;

            using var termination = OperatingSystem.IsWindows() ? null : PosixSignalRegistration.Create(PosixSignal.SIGTERM, signal =>
            {
                signal.Cancel = true;
                stopping.Cancel();
            });

            try
            {
                await using var server = new SmbServer(new SmbServerOptions
                {
                    Address = settings.GetValue("addr"),
                    Shares = shares,
                    Authentication = authentication,
                    MaximumDialect = settings.GetValue("dialect") is { } dialect ? Convert.ToUInt16(dialect, 16) : WireConstants.DialectSMB302,
                    RequireEncryption = mode == "encrypted" || settings.IsEnabled("require-encryption"),
                    RequireSigning = settings.IsEnabled("require-signing"),
                    Log = Console.Error.WriteLine,
                });
                try
                {
                    await server.ListenAndServeAsync(stopping.Token).ConfigureAwait(false);
                }
                catch (Exception error) when (mode == "mem-backend" && error is FormatException or System.Net.Sockets.SocketException or IOException)
                {
                    // The Go memory example logs listener errors and returns normally.
                    await Console.Error.WriteLineAsync(error.Message);
                }
            }
            finally
            {
                Console.CancelKeyPress -= onCancel;
            }

            return 0;
        }
        catch (Exception error)
        {
            await Console.Error.WriteLineAsync(error.Message);
            return 1;
        }
    }
}

internal sealed record UserEntry
{
    [JsonPropertyName("domain")]
    public string? Domain { get; init; }

    [JsonPropertyName("username")]
    public string? Username { get; init; }

    [JsonPropertyName("password")]
    public string? Password { get; init; }

    public UserEntry(string? domain, string? username, string? password)
    {
        Domain = domain;
        Username = username;
        Password = password;
    }
}

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(UserEntry[]))]
internal sealed partial class HostJsonContext : JsonSerializerContext;

internal sealed class FileCredentials : ICredentialLookup
{
    private readonly Dictionary<(string Domain, string User), byte[]> _keys = [];

    private FileCredentials(IEnumerable<UserEntry?> users)
    {
        foreach (var entry in users)
        {
            var domain = entry?.Domain ?? string.Empty;
            var username = entry?.Username ?? string.Empty;
            var identity = CaseFold(domain, username);
            if (!_keys.ContainsKey(identity))
                _keys.Add(identity, NtlmServer.ComputeResponseKey(entry?.Password ?? string.Empty, username, domain));
        }
    }

    public static FileCredentials Parse(string json) => new FileCredentials(JsonSerializer.Deserialize(json, HostJsonContext.Default.UserEntryArray) ?? []);

    public ValueTask<ReadOnlyMemory<byte>?> LookupNtOwfV2Async(string domain, string user, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!_keys.TryGetValue(CaseFold(domain, user), out var bytes))
            return ValueTask.FromResult<ReadOnlyMemory<byte>?>(null);

        return ValueTask.FromResult<ReadOnlyMemory<byte>?>(new ReadOnlyMemory<byte>(bytes.ToArray()));
    }

    private static (string Domain, string User) CaseFold(string domain, string user) => (domain.ToLowerInvariant().ToUpperInvariant(), user.ToLowerInvariant().ToUpperInvariant());
}
