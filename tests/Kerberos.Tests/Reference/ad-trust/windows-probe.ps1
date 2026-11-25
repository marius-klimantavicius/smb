# Run on the resource overlay after staging the payload and both fixture keytabs.
# Standard input is JSON with Profile and HomeDomainSid.
$ErrorActionPreference = 'Stop'
$settings = [Console]::In.ReadToEnd() | ConvertFrom-Json
$ProgressPreference = 'SilentlyContinue'
switch ($settings.Profile) {
    'aes' { $as = $tgs = 'aes256-cts-hmac-sha1-96'; $expected = 18; $weak = 'false' }
    'rc4' { $as = $tgs = 'rc4-hmac'; $expected = 23; $weak = 'true' }
    default { throw 'Expected aes or rc4' }
}
if ($settings.HomeDomainSid -notmatch '^S-1-5-21-(\d+-){2}\d+$') { throw 'Expected an observed home domain SID' }

Set-Location -LiteralPath 'C:\Program Files\AdTrustFixture'
$conf = Join-Path (Get-Location) 'client.conf'
@"
[libdefaults]
 default_realm = HOME.TRUST.TEST
 dns_lookup_realm = false
 dns_lookup_kdc = false
 canonicalize = true
 ticket_lifetime = 24h
 forwardable = true
 noaddresses = false
 udp_preference_limit = 1
 allow_weak_crypto = $weak
 default_tkt_enctypes = $as
 default_tgs_enctypes = $tgs
 permitted_enctypes = $as $tgs
[realms]
 HOME.TRUST.TEST = {
  kdc = 10.74.21.10:88
 }
 RESOURCE.TRUST.TEST = {
  kdc = 10.74.21.20:88
 }
[domain_realm]
 .home.trust.test = HOME.TRUST.TEST
 home.trust.test = HOME.TRUST.TEST
 .resource.trust.test = RESOURCE.TRUST.TEST
 resource.trust.test = RESOURCE.TRUST.TEST
"@ | Set-Content -Encoding Ascii -LiteralPath $conf

Write-Output "Profile $($settings.Profile) AS $as TGS $tgs expected service session enctype $expected"
& .\AdTrust.exe $conf $expected $settings.HomeDomainSid
exit $LASTEXITCODE
