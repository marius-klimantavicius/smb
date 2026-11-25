#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $# == 2 ]] || { echo "Usage: $0 PINNED_GOKRB5_V8_DIR BUILD_DIR" >&2; exit 2; }
gokrb5=$(realpath "$1")
stage=$(realpath -m "$2")
fixture=$(cd -- "$(dirname -- "$0")" && pwd)
repo=$(cd -- "$fixture/../../../.." && pwd)

mkdir -m 700 -- "$stage"
cp -- "$fixture/probe.cs.txt" "$stage/Program.cs"
cat >"$stage/AdTrust.csproj" <<'PROJECT'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="$(KerberosProject)" />
  </ItemGroup>
</Project>
PROJECT
go version
dotnet --version
dotnet publish "$stage/AdTrust.csproj" -c Release -r win-x64 --self-contained true \
    --artifacts-path "$stage/artifacts" -o "$stage/bin" \
    -p:RestorePackagesWithLockFile=false -p:NuGetLockFilePath="$stage/packages.lock.json" \
    -p:KerberosProject="$repo/src/Kerberos/Kerberos.csproj"
(cd -- "$gokrb5" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -mod=readonly -o "$stage/bin/gokrb5.exe" "$fixture/client.go")
(cd -- "$stage/bin" && zip -q -r "$stage/payload.zip" .)
