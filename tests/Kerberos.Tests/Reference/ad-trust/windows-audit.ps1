# Record KDC event metadata for the synthetic account without serializing event payloads.
$ErrorActionPreference = 'Stop'
$start = (Get-Date).AddMinutes(-30)
$events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768,4769,4771; StartTime=$start}
foreach ($event in ($events | Sort-Object RecordId)) {
    $fields = @{}
    foreach ($item in ([xml]$event.ToXml()).Event.EventData.Data) {
        $fields[$item.Name] = $item.InnerText
    }
    if ($fields.TargetUserName -notmatch '^testuser1(@HOME\.TRUST\.TEST)?$') { continue }
    $values = foreach ($name in @('TargetUserName','ServiceName','Status','PreAuthType','TicketEncryptionType',
        'SessionKeyEncryptionType','ClientAdvertizedEncryptionTypes')) {
        if ($fields.ContainsKey($name)) { "$name=$(($fields[$name] -replace '\s+', ' ').Trim())" }
    }
    Write-Output "$($env:COMPUTERNAME) record $($event.RecordId) event $($event.Id) $($values -join ' ')"
}
