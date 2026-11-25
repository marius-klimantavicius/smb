# Standard input is JSON with Role and a freshly generated DsrmPassword.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$settings = [Console]::In.ReadToEnd() | ConvertFrom-Json
switch ($settings.Role) {
    'home' {
        $ip = '10.74.21.10'
        $mac = '52-54-00-74-21-10'
        $domain = 'home.trust.test'
        $netbios = 'HOME'
    }
    'resource' {
        $ip = '10.74.21.20'
        $mac = '52-54-00-74-21-20'
        $domain = 'resource.trust.test'
        $netbios = 'RESOURCE'
    }
    default { throw 'Expected home or resource role' }
}

$os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$system = Get-CimInstance Win32_ComputerSystem
if ($system.PartOfDomain) { throw 'Expected an unjoined Windows overlay' }
Write-Output "$($os.ProductName) build $($os.CurrentBuild).$($os.UBR) $($os.InstallationType) hostname $env:COMPUTERNAME"

# Promotion changes the local Administrator into the forest's Administrator.
# Keep key authentication and allow that same operator principal after reboot.
$sshdConfig = Join-Path $env:ProgramData 'ssh\sshd_config'
$sshd = Get-Content -LiteralPath $sshdConfig -Raw
$allow = "AllowUsers administrator $($netbios.ToLowerInvariant())\administrator administrator?$($netbios.ToLowerInvariant())*"
if ($sshd -match '(?im)^AllowUsers\s+administrator\s*$') {
    $sshd = $sshd -replace '(?im)^AllowUsers[^\r\n]*', $allow
} elseif ($sshd -match '(?im)^AllowUsers\s+') {
    throw 'Unexpected base SSH user allowlist'
} else {
    $sshd = "$allow`r`n$sshd"
}
Set-Content -LiteralPath $sshdConfig -Encoding Ascii -Value $sshd
& "$env:WINDIR\System32\OpenSSH\sshd.exe" -t -f $sshdConfig
if ($LASTEXITCODE -ne 0) { throw 'Could not validate the overlay SSH configuration' }

$adapters = @(Get-NetAdapter)
$lan = @($adapters | Where-Object MacAddress -eq $mac)
$admin = @($adapters | Where-Object MacAddress -in @('52-54-00-22-20-26', '52-54-00-25-11-18'))
if ($lan.Count -ne 1 -or $admin.Count -ne 1) { throw 'Missing a fixture NIC' }
New-NetIPAddress -InterfaceIndex $lan.ifIndex -IPAddress $ip -PrefixLength 24 | Out-Null
Set-DnsClientServerAddress -InterfaceIndex $lan.ifIndex -ServerAddresses $ip
Set-DnsClient -InterfaceIndex $admin.ifIndex -RegisterThisConnectionsAddress $false
Set-DnsClientServerAddress -InterfaceIndex $admin.ifIndex -ServerAddresses $ip
Set-NetIPInterface -InterfaceIndex $lan.ifIndex -AddressFamily IPv4 -InterfaceMetric 5
Write-Output "Isolated LAN $ip/24, DNS $ip, management DNS registration off"

$result = Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
if (!$result.Success) { throw 'AD DS feature installation failed' }
Import-Module ADDSDeployment
Install-ADDSForest -DomainName $domain -DomainNetbiosName $netbios -InstallDns `
    -DomainMode WinThreshold -ForestMode WinThreshold -CreateDnsDelegation:$false `
    -SafeModeAdministratorPassword (ConvertTo-SecureString $settings.DsrmPassword -AsPlainText -Force) `
    -Force -NoRebootOnCompletion
if ($?) { shutdown.exe /r /t 2 }
