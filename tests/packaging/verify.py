"""Pack and run independent .NET consumers using only a fresh local NuGet feed."""

from pathlib import Path
import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile


ROOT = Path(__file__).resolve().parents[2]
SHARED = {"Smb.Authentication", "Smb.Cryptography", "Smb.Transport", "Smb.Wire"}
DEPENDENCIES = {name: set() for name in SHARED | {"Kerberos"}}
DEPENDENCIES["Smb.Client"] = SHARED
DEPENDENCIES["Smb.Server"] = SHARED | {"Kerberos"}
UPSTREAM_NOTICES = {
    "Kerberos": ["gokrb5.LICENSE", "gokrb5.NOTICE"],
    "Smb.Cryptography": ["go-smb2-cmac.LICENSE", "go-smb2-ccm.LICENSE"],
    "Smb.Server": ["go-smb-server.LICENSE", "go-filepath.LICENSE"],
    "Smb.Transport": ["go-smb-server.LICENSE", "go-smb2.LICENSE"],
}

CONSUMERS = {
    "Kerberos": '''
using System.Globalization;
using System.IO;
using Smb.Kerberos;
var config = KerberosConfiguration.Parse("[libdefaults]\\n default_realm = PORT.TEST");
IKerberosAuthenticator authenticator = new KerberosBasicAuthenticator(
    "Basic invalid!", "HTTP/host.port.test", config, new KerberosService(new Keytab()));
if (config.Defaults.DefaultRealm != "PORT.TEST" || authenticator.Mechanism != "Kerberos Basic")
    return 1;
try { await authenticator.AuthenticateAsync(); return 1; }
catch (System.FormatException) { }
var culture = (CultureInfo)CultureInfo.InvariantCulture.Clone();
culture.NumberFormat.NumberDecimalSeparator = ",";
CultureInfo.CurrentCulture = culture;
using var clientLog = new StringWriter();
using var serviceLog = new StringWriter();
using var client = KerberosClient.WithPassword("fixture", "PORT.TEST", "fixture", config,
    new() { Logger = clientLog.Write });
client.Log("client {0} {1:F1}", "fixture", 1.5);
client.Log("line\\n");
new SpnegoMechanism(client, "HTTP/localhost").Log("ignored");
var service = new KerberosService(new Keytab(), new() { Logger = serviceLog.Write });
new SpnegoMechanism(service).Log("service {0}", 7);
return config.Defaults.DefaultRealm == "PORT.TEST"
    && clientLog.ToString() == "client fixture 1.5\\nline\\n"
    && serviceLog.ToString() == "service 7\\n"
    && KerberosHttp.UnauthorizedMessage == "Unauthorised.\\n" ? 0 : 1;
''',
    "Smb.Client": '''
using Smb.Authentication;
using Smb.Client;
using var auth = new NtlmInitiator(user: "package-test", password: "fixture");
var dialer = new Dialer { Initiator = auth };
return dialer.Negotiator is null || auth.Negotiate().Length == 0 ? 1 : 0;
''',
    "Smb.Server": '''
using System.Net;
using System.Security.Cryptography;
using Smb.Authentication;
using Smb.Kerberos;
using Smb.Server;
using Smb.Server.Vfs;
const string user = "package-test";
const string domain = "PORT";
const string password = "fixture";
const string sid = "S-1-5-21-1-2-3-1000";
var credentials = new MemoryCredentials();
credentials.Add(domain, user, password);
int verified = 0;
var factory = AuthenticationCallbacks.WithVerifiedIdentity(NtlmServer.CreateFactory(credentials, "PORT"),
    (identity, cancellationToken) => {
        cancellationToken.ThrowIfCancellationRequested();
        verified++;
        return System.Threading.Tasks.ValueTask.FromResult(identity with { Sid = sid, Groups = ["local"] });
    });
using var client = new NtlmInitiator(user, password, domain);
var initiator = new SpnegoInitiator(client);
var acceptor = factory();
var challenge = await acceptor.AcceptAsync(initiator.Negotiate());
if (verified != 0 || challenge.Identity is not null || challenge.OutputToken is null)
    return 1;
var result = await acceptor.AcceptAsync(initiator.Authenticate(challenge.OutputToken));
if (result.SessionKey is not { Length: > 0 } key)
    return 1;
CryptographicOperations.ZeroMemory(key);
if (verified != 1 || result.Identity is not { Username: user, Domain: domain, Sid: sid, Groups: ["local"] })
    return 1;
initiator.Complete(result.OutputToken);

var kerberos = KerberosAuthentication.CreateFactory(new Keytab(), new KerberosServiceOptions {
    MaxClockSkew = System.TimeSpan.FromMinutes(2), KeytabPrincipal = "cifs/port.test",
    Logger = _ => { }, DecodePac = false
});
if (object.ReferenceEquals(kerberos(), kerberos()))
    return 1;

await using var server = new SmbServer(new SmbServerOptions {
    EndPoint = new(IPAddress.Loopback, 0),
    Shares = [new DiskShare("test", new PipeBackend())],
    Authentication = factory
});
using var stop = new System.Threading.CancellationTokenSource();
var listening = server.ListenAndServeAsync(stop.Token);
int port = server.LocalEndPoint?.Port ?? 0;
await stop.CancelAsync();
await listening;
return port > 0 ? 0 : 1;
''',
}


def dotnet(cwd, *args, env=None):
    subprocess.run(["dotnet", *map(str, args)], cwd=cwd, env=env, check=True)


def inspect_package(feed, name):
    [package] = list(feed.glob(f"{name}.*.nupkg"))
    with zipfile.ZipFile(package) as archive:
        [nuspec] = [path for path in archive.namelist() if path.endswith(".nuspec")]
        metadata = ET.fromstring(archive.read(nuspec)).find("{*}metadata")
        version = metadata.findtext("{*}version")
        actual = {d.get("id") for d in metadata.findall(".//{*}dependency")}
        if metadata.findtext("{*}id") != name or actual != DEPENDENCIES[name]:
            raise ValueError(f"{package.name} declares {sorted(actual)}, expected {sorted(DEPENDENCIES[name])}")
        if f"lib/net10.0/{name}.dll" not in archive.namelist():
            raise ValueError(f"No .NET 10 assembly in {package.name}")
        project = ROOT / "src" / name
        licenses = [ROOT / "notices" / filename for filename in UPSTREAM_NOTICES.get(name, [])]
        licenses.extend((project / "Licenses").glob("*.LICENSE"))
        notices = {f"licenses/{path.name}": path for path in licenses}
        if name != "Smb.Server":
            notices["THIRD-PARTY-NOTICES.txt"] = project / "THIRD-PARTY-NOTICES.txt"
        for entry, source in notices.items():
            if entry not in archive.namelist() or archive.read(entry) != source.read_bytes():
                raise ValueError(f"{package.name} is missing the original {entry}")
        return version


def verify(scratch):
    feed = scratch / "feed"
    feed.mkdir()
    env = {**os.environ, "NUGET_PACKAGES": str(scratch / "package-cache")}
    dotnet(ROOT, "restore", "Smb.slnx", "--locked-mode", "--source", feed, env=env)
    dotnet(ROOT, "build", "Smb.slnx", "-c", "Release", "--no-restore", env=env)
    versions = {}
    for name in sorted(DEPENDENCIES):
        dotnet(ROOT, "pack", ROOT / "src" / name, "-c", "Release", "--no-build", "-o", feed, env=env)
        versions[name] = inspect_package(feed, name)

    for name, program in CONSUMERS.items():
        consumer = scratch / name
        consumer.mkdir()
        (consumer / "Program.cs").write_text(program.lstrip())
        (consumer / "Consumer.csproj").write_text(f'''<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework></PropertyGroup>
  <ItemGroup><PackageReference Include="{name}" Version="{versions[name]}" /></ItemGroup>
</Project>
''')
        dotnet(consumer, "restore", "--source", feed, env=env)
        dotnet(consumer, "run", "-c", "Release", "--no-restore", env=env)
        print(f"{name} package consumer passed.", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="smb-packages-") as directory:
        verify(Path(directory))
