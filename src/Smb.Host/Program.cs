using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using Smb.Authentication;
using Smb.Host;
using Smb.Kerberos;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;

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
  samba-kerberos-auth
                Serve a Samba or Active Directory principal using its exported keytab.

Options
  --addr ADDRESS          Listen endpoint, default :445
  --dir DIRECTORY         Share root, default /tmp/smbshare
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

if (args.Contains("--help") || args.Contains("-h") || args.Length == 0)
{
    Console.WriteLine(help);
    return 0;
}

try
{
    string mode = args[0];
    var settings = ParseOptions(args.AsSpan(1));
    string Get(string key, string fallback) => settings.GetValueOrDefault(key) ?? fallback;

    string root = Get("dir", mode == "samba-kerberos-auth" ? "/srv/share" : "/tmp/smbshare");
    string shareName = Get("share", "share");
    var endpoint = await ParseEndPointAsync(Get("addr", ":445")).ConfigureAwait(false);
    var shares = mode switch
    {
        "mem-backend" => new[] { new DiskShare(shareName, new MemoryBackend()) },
        "multi-share" => new[]
        {
            new DiskShare("documents", new LocalBackend(Get("docs", "/tmp/smb-docs"))),
            new DiskShare("media", new LocalBackend(Get("media", "/tmp/smb-media"))),
            new DiskShare("scratch", new LocalBackend(Get("scratch", "/tmp/smb-scratch")))
        },
        "localdisk" or "ntlm-auth" or "encrypted" or "custom-auth" or "kerberos-auth" or "samba-kerberos-auth" =>
            new[] { new DiskShare(shareName, new LocalBackend(root)) },
        _ => throw new ArgumentException($"Unknown mode '{mode}'.")
    };

    string serverName = Get("server-name", "FILESRV");
    AuthenticatorFactory authentication;
    if (mode is "kerberos-auth" or "samba-kerberos-auth")
    {
        string defaultKeytab = mode == "kerberos-auth" ? "/etc/krb5.keytab" : "/etc/krb5.smb.keytab";
        authentication = KerberosAuthentication.CreateFactory(Keytab.Load(Get("keytab", defaultKeytab)),
            new KerberosServiceOptions
            {
                KeytabPrincipal = settings.GetValueOrDefault("spn"),
                DecodePac = !settings.ContainsKey("no-pac"),
                RequireValidPac = false
            });
    }
    else if (mode == "custom-auth" || settings.ContainsKey("users"))
    {
        string json = await File.ReadAllTextAsync(Get("users", "users.json")).ConfigureAwait(false);
        authentication = NtlmServer.CreateFactory(FileCredentials.Parse(json), serverName);
    }
    else
    {
        var credentials = new MemoryCredentials();
        if (settings.TryGetValue("user", out string? user))
        {
            var password = Environment.GetEnvironmentVariable("SMB_PASSWORD") ??
                throw new ArgumentException("Set SMB_PASSWORD when using --user.");
            credentials.Add(Get("domain", "WORKGROUP"), user!, password);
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
            EndPoint = endpoint,
            Shares = shares,
            Authentication = authentication,
            MaximumDialect = settings.TryGetValue("dialect", out string? dialect)
                ? Convert.ToUInt16(dialect, 16)
                : WireConstants.DialectSMB302,
            RequireEncryption = mode == "encrypted" || settings.ContainsKey("require-encryption"),
            RequireSigning = settings.ContainsKey("require-signing"),
            Log = Console.Error.WriteLine
        });
        await server.ListenAndServeAsync(stopping.Token).ConfigureAwait(false);
    }
    finally
    {
        Console.CancelKeyPress -= onCancel;
    }
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}

static async Task<IPEndPoint> ParseEndPointAsync(string address)
{
    if (address.StartsWith(':'))
    {
        string any = Socket.OSSupportsIPv6 ? "[::]" : "0.0.0.0";
        return IPEndPoint.Parse(any + address);
    }
    if (IPEndPoint.TryParse(address, out var endpoint))
        return endpoint;

    int separator = address.LastIndexOf(':');
    if (separator <= 0 || !ushort.TryParse(address.AsSpan(separator + 1), out ushort port))
        throw new ArgumentException($"Invalid listen endpoint '{address}'.");
    IPAddress[] addresses = await Dns.GetHostAddressesAsync(address[..separator]).ConfigureAwait(false);
    if (addresses.Length == 0)
        throw new ArgumentException($"No addresses found for '{address[..separator]}'.");
    return new IPEndPoint(addresses.FirstOrDefault(ip => ip.AddressFamily == AddressFamily.InterNetwork)
        ?? addresses[0], port);
}

static Dictionary<string, string?> ParseOptions(ReadOnlySpan<string> args)
{
    var settings = new Dictionary<string, string?>(StringComparer.Ordinal);
    for (int index = 0; index < args.Length; index++)
    {
        string key = args[index].TrimStart('-');
        if (key is "require-encryption" or "require-signing" or "no-pac")
        {
            settings.Add(key, null);
            continue;
        }
        if (key is not ("addr" or "dir" or "share" or "domain" or "server-name" or "user" or
            "users" or "dialect" or "keytab" or "spn" or "docs" or "media" or "scratch"))
            throw new ArgumentException($"Unknown option '{args[index]}'.");
        if (index + 1 == args.Length)
            throw new ArgumentException($"Option '{args[index]}' requires a value.");
        settings.Add(key, args[++index]);
    }
    return settings;
}

internal sealed record UserEntry(
    [property: JsonPropertyName("domain")] string? Domain,
    [property: JsonPropertyName("username")] string? Username,
    [property: JsonPropertyName("password")] string? Password);

internal sealed class FileCredentials : ICredentialLookup
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };
    private readonly Dictionary<(string Domain, string User), byte[]> keys = [];

    private FileCredentials(IEnumerable<UserEntry?> users)
    {
        foreach (var entry in users)
        {
            string domain = entry?.Domain ?? string.Empty;
            string username = entry?.Username ?? string.Empty;
            var identity = CaseFold(domain, username);
            if (!keys.ContainsKey(identity))
                keys.Add(identity, NtlmServer.ComputeResponseKey(entry?.Password ?? string.Empty, username, domain));
        }
    }

    public static FileCredentials Parse(string json) => new(JsonSerializer.Deserialize<UserEntry?[]>(json, JsonOptions) ?? []);

    public ValueTask<ReadOnlyMemory<byte>?> LookupNtOwfV2Async(string domain, string user, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!keys.TryGetValue(CaseFold(domain, user), out var bytes))
            return ValueTask.FromResult<ReadOnlyMemory<byte>?>(null);
        return ValueTask.FromResult<ReadOnlyMemory<byte>?>(new ReadOnlyMemory<byte>(bytes.ToArray()));
    }

    private static (string Domain, string User) CaseFold(string domain, string user) =>
        (domain.ToLowerInvariant().ToUpperInvariant(), user.ToLowerInvariant().ToUpperInvariant());
}
