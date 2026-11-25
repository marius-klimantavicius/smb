# Standard input is JSON with Action and, for Trust, a disposable TrustPassword.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$settings = [Console]::In.ReadToEnd() | ConvertFrom-Json
Import-Module ActiveDirectory
$domain = Get-ADDomain -Server localhost
$dir = 'C:\Program Files\AdTrustFixture'
switch ($domain.DNSRoot) {
    'home.trust.test' {
        $ip = '10.74.21.10'
        $peer = 'resource.trust.test'
        $peerIp = '10.74.21.20'
        $account = 'testuser1'
        $principal = 'testuser1'
        $keytab = 'client.keytab'
    }
    'resource.trust.test' {
        $ip = '10.74.21.20'
        $peer = 'home.trust.test'
        $peerIp = '10.74.21.10'
        $account = 'trust-http'
        $principal = 'HTTP/host.resource.trust.test'
        $keytab = 'service.keytab'
    }
    default { throw 'Expected a disposable trust forest' }
}

function Check-Exit([string]$command) {
    if ($LASTEXITCODE -ne 0) { throw "$command exit $LASTEXITCODE" }
}

function Write-EncryptionSetting($path, $name) {
    $value = (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction SilentlyContinue).$name
    if ($null -eq $value) { Write-Output "$name unset ($path)" }
    else { Write-Output ('{0} 0x{1:X} ({2})' -f $name, $value, $path) }
}

function Invoke-Ktpass([string[]]$commandArgs) {
    $ErrorActionPreference = 'Continue'
    & ktpass.exe @commandArgs *> (Join-Path $dir 'ktpass.log')
    Check-Exit 'ktpass'
}

switch ($settings.Action) {
    'Prepare' {
        Write-Output "$($domain.DNSRoot) SID $($domain.DomainSID) controller $($domain.PDCEmulator)"
        New-Item -ItemType Directory -Path $dir | Out-Null
        Add-DnsServerConditionalForwarderZone -Name $peer -MasterServers $peerIp
        $records = Get-DnsServerResourceRecord -ZoneName $domain.DNSRoot -RRType A |
            Where-Object HostName -in @('@', $env:COMPUTERNAME)
        foreach ($record in $records) {
            if ($record.RecordData.IPv4Address.IPAddressToString -eq '10.0.2.15') {
                Remove-DnsServerResourceRecord -ZoneName $domain.DNSRoot -InputObject $record -Force
            }
        }
        $addresses = @(Resolve-DnsName $domain.PDCEmulator -Type A -DnsOnly |
            Where-Object Type -eq A | Select-Object -ExpandProperty IPAddress)
        if ($addresses.Count -ne 1 -or $addresses[0] -ne $ip) {
            throw "Controller DNS must resolve to the private adapter. Saw $addresses"
        }
        foreach ($sub in @('Kerberos Authentication Service', 'Kerberos Service Ticket Operations')) {
            auditpol.exe /set "/subcategory:$sub" /success:enable /failure:enable | Out-Null
            Check-Exit 'auditpol'
        }
    }
    'Trust' {
        Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$peer" -Type SRV -DnsOnly |
            Where-Object Type -eq SRV | Select-Object -ExpandProperty NameTarget
        $forest = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()
        $forest.CreateLocalSideOfTrustRelationship($peer, 'Bidirectional', $settings.TrustPassword)
        Write-Output "Created $($forest.Name) side of bidirectional forest trust with $peer"
    }
    'Keys' {
        $forest = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()
        $forest.VerifyOutboundTrustRelationship($peer)
        Write-Output "Verified outbound forest trust with $peer"
        $realm = $domain.DNSRoot.ToUpperInvariant()
        $password = ConvertTo-SecureString $settings.AccountPassword -AsPlainText -Force
        if (!(Get-ADUser -Filter "SamAccountName -eq '$account'")) {
            New-ADUser -Name $account -SamAccountName $account -UserPrincipalName "$account@$realm" `
                -AccountPassword $password -Enabled $true
        }
        # Generate just AES-256 and RC4. The Windows Server 2025 "All"
        # export attempts older algorithms that its ktpass cannot hash.
        $aesKeytab = Join-Path $dir 'aes.keytab'
        $output = Join-Path $dir $keytab
        $common = @('/princ', "$principal@$realm", '/pass', $settings.AccountPassword,
            '/ptype', 'KRB5_NT_PRINCIPAL')
        Invoke-Ktpass ($common + @('/mapuser', "$($domain.NetBIOSName)\$account", '/mapop', 'add',
            '-desonly', '+Answer', '/crypto', 'AES256-SHA1', '/out', $aesKeytab))
        $kvno = (Get-ADUser $account -Properties 'msDS-KeyVersionNumber').'msDS-KeyVersionNumber'
        Invoke-Ktpass ($common + @('/in', $aesKeytab, '/crypto', 'RC4-HMAC-NT', '/kvno', "$kvno", '/out', $output))
        if (!(Test-Path -LiteralPath $output)) { throw 'ktpass produced no keytab' }
        Remove-Item -LiteralPath $aesKeytab, (Join-Path $dir 'ktpass.log')
        if ($account -eq 'trust-http') {
            $user = Get-ADUser $account -Properties ServicePrincipalName
            if ($user.ServicePrincipalName -notcontains $principal) { setspn.exe -S $principal $account; Check-Exit 'setspn' }
        }
    }
    'State' {
        $forestMode = (Get-ADForest -Server localhost).ForestMode
        Write-Output "Domain mode $($domain.DomainMode) forest mode $forestMode"
        $trust = Get-ADTrust -Identity $peer -Properties 'msDS-SupportedEncryptionTypes'
        $mask = $trust.'msDS-SupportedEncryptionTypes'
        if ($null -eq $mask) { $mask = 'unset' } else { $mask = '0x{0:X}' -f $mask }
        Write-Output "Trust $($trust.Source) -> $($trust.Target) direction $($trust.Direction) ForestTransitive $($trust.ForestTransitive) SelectiveAuthentication $($trust.SelectiveAuthentication) SIDFilteringForestAware $($trust.SIDFilteringForestAware) enctypes $mask"
        $user = Get-ADUser $account -Properties 'msDS-SupportedEncryptionTypes','msDS-KeyVersionNumber',ServicePrincipalName,DoesNotRequirePreAuth
        $mask = $user.'msDS-SupportedEncryptionTypes'
        if ($null -eq $mask) { $mask = 'unset' } else { $mask = '0x{0:X}' -f $mask }
        Write-Output "Account $($user.SamAccountName) UPN $($user.UserPrincipalName) SPN $($user.ServicePrincipalName -join ',') enctypes $mask kvno $($user.'msDS-KeyVersionNumber') Enabled $($user.Enabled) DoesNotRequirePreAuth $($user.DoesNotRequirePreAuth)"
        Write-EncryptionSetting 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' 'DefaultDomainSupportedEncTypes'
        Write-EncryptionSetting 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' 'RC4DefaultDisablementPhase'
        Write-EncryptionSetting 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' 'SupportedEncryptionTypes'
        Write-EncryptionSetting 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters' 'SupportedEncryptionTypes'
    }
    default { throw 'Expected Prepare, Trust, Keys or State' }
}
