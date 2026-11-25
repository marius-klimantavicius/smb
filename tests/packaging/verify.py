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
using Smb.Kerberos;
var config = KerberosConfiguration.Parse("[libdefaults]\\n default_realm = PORT.TEST");
return config.Defaults.DefaultRealm == "PORT.TEST" ? 0 : 1;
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
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
await using var server = new SmbServer(new SmbServerOptions {
    EndPoint = new(IPAddress.Loopback, 0),
    Shares = [new DiskShare("test", new PipeBackend())],
    Authentication = GuestAuthentication.CreateFactory()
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
