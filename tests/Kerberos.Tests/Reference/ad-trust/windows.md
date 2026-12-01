# Windows AD forest trust comparison

Both pinned gokrb5 v8.4.4 and the managed Kerberos client passed the RC4 assertion in `TestClient_GetServiceTicket_AD_TRUST_USER_DOMAIN`. Each used a synthetic home-domain user keytab and requested only RC4-HMAC for AS and TGS, with canonicalization enabled and the resource realm mapped. The probe replayed the upstream assertions using the fixture's names and generated keytabs. [Pinned upstream test](https://github.com/jcmturner/gokrb5/blob/47cd2e7744531465a983bf457bac38e6ad8f4684/v8/client/client_ad_integration_test.go#L89) · [Run evidence](windows.txt)

| Profile | Pinned Go | Managed client |
| --- | --- | --- |
| RC4-HMAC AS and TGS | Keytab login, cross-domain TGT and exact HTTP service principal passed. Service session and ticket encryption were both 23. Go decrypted the ticket and verified the PAC. HTTP 204 confirmed the same identity at the resource acceptor. | Keytab login, cross-domain TGT and exact HTTP service principal passed. Service session and ticket encryption were both 23. HTTP 204 required a verified PAC from the resource acceptor. |
| AES-256-SHA1 AS and TGS | Keytab login passed. The home KDC returned `KDC_ERR_ETYPE_NOSUPP` (14) for `krbtgt/RESOURCE.TRUST.TEST`. | Same login success and error 14 at the home KDC. |

The ticket was for `HTTP/host.resource.trust.test@RESOURCE.TRUST.TEST`. The HTTP acceptor used that service's keytab and verified the PAC server checksum before returning 204. It checked the authenticated principal `testuser1@HOME.TRUST.TEST`, PAC effective name `testuser1`, logon domain `HOME`, the independently queried home domain SID, and the associated Domain Users SID. The Windows Security log confirms encrypted timestamp preauthentication (type 2) in the home realm and session key enctype `0x17` (23) on both resource ticket issuances.

| Setting | Home forest | Resource forest |
| --- | --- | --- |
| KDC | Windows Server 2022 Server Core, build 20348.587 | Windows Server 2025 Server Core, build 26100.32230 |
| Domain and private IP | `HOME.TRUST.TEST`, `10.74.21.10` | `RESOURCE.TRUST.TEST`, `10.74.21.20` |
| Functional level | Windows Server 2016 | Windows Server 2016 |
| Synthetic account | `testuser1` | `trust-http` |
| Trust and account Kerberos enctype attributes | Unset | Unset |
| KDC and Kerberos policy overrides checked in the run | Unset | Unset |

The bidirectional forest trust was verified in both outbound directions. QEMU opened the source guest disks as read-only backing files. The controllers shared a private Unix-socket network, with separate restricted loopback SSH forwards for administration. Both clients and the HTTP acceptor ran on the resource overlay. The Windows result describes the builds and default policy above. The Samba fixture used a different trust enctype policy and rejected the RC4-only request. [Samba comparison](README.md) · [Microsoft KDC RC4 servicing guidance](https://support.microsoft.com/en-gb/servicing/os/windows/2025/11/how-to-manage-kerberos-kdc-usage-of-rc4-for-service-account-ticket-issuance-changes-related-to-cve-2)

## Reproduce

Use a Linux host with QEMU/KVM and two powered-off Windows guests with qcow2 disks and OpenSSH enabled for administrator access. The launcher boots the Server 2022 home guest in BIOS mode and the Server 2025 resource guest in UEFI mode. Supply the firmware code and the resource guest's variables file. The launcher copies the variables file into the run directory.

Supply an SSH config for the fixture's loopback forwards. Replace the identity and known-hosts paths with the files for each guest. This example uses `home` and `resource` as the key names in those known-hosts files.

```sshconfig
Host home home-domain
    Port 23721
    HostKeyAlias home
    IdentityFile /path/to/home-identity
    UserKnownHostsFile /path/to/home-known-hosts
Host resource resource-domain
    Port 23722
    HostKeyAlias resource
    IdentityFile /path/to/resource-identity
    UserKnownHostsFile /path/to/resource-known-hosts
Host home-domain
    User administrator@home.trust.test
Host resource-domain
    User administrator@resource.trust.test
Host *
    HostName 127.0.0.1
    User Administrator
    IdentitiesOnly yes
    StrictHostKeyChecking yes
    BatchMode yes
    ConnectTimeout 5
```

Set `gokrb5` to the pinned Go v8 module checkout or cache directory, and choose a new path for the run directory.

```bash
umask 077
fixture=tests/Kerberos.Tests/Reference/ad-trust
scratch=$(mktemp -d)
run=$scratch/run
gokrb5=/path/to/pinned/gokrb5/v8
"$fixture/windows-vm.sh" start "$run" \
    /path/to/windows-2022.qcow2 /path/to/windows-2025.qcow2 \
    /path/to/OVMF_CODE.fd /path/to/OVMF_VARS.fd /path/to/ad-trust-ssh.config
"$fixture/windows-build.sh" "$gokrb5" "$run/build"
```

1. For each role (`home` and `resource`), make a private JSON file with `Role` and a freshly generated `DsrmPassword`. Invoke `"$fixture/windows-vm.sh" ps "$run" "$role" "$fixture/windows-promote.ps1" "$run/$role-promote.json"` after SSH is ready. The promotions can run concurrently. Each role reboots and becomes accessible as `"$role-domain"`. Confirm `whoami.exe` returns the corresponding domain Administrator via the new alias.
2. Use `windows-setup.ps1` through `windows-vm.sh ps` with the domain aliases. Run the `Prepare` action on each role with JSON `{"Action":"Prepare"}`. Keep the home domain SID printed there. Run `Trust` on both roles with one freshly generated shared `TrustPassword`. Once both trust objects exist, run `Keys` on both roles with a different fresh `AccountPassword` for each synthetic account. Use `State` on each to record the trust, account and KDC settings. All inputs are JSON files passed over SSH on standard input.
3. Stage the self-contained executables and the client keytab. The service keytab stays in the resource overlay. Use the SSH configuration generated by the launcher.

   ```bash
   scp -F "$run/ssh.config" "$run/build/payload.zip" 'resource-domain:C:/Program Files/AdTrustFixture/payload.zip'
   ssh -F "$run/ssh.config" resource-domain \
       'Expand-Archive -LiteralPath "C:/Program Files/AdTrustFixture/payload.zip" -DestinationPath "C:/Program Files/AdTrustFixture"'
   scp -F "$run/ssh.config" 'home-domain:C:/Program Files/AdTrustFixture/client.keytab' "$run/client.keytab"
   scp -F "$run/ssh.config" "$run/client.keytab" 'resource-domain:C:/Program Files/AdTrustFixture/client.keytab'
   ```

4. Run `windows-probe.ps1` on `resource-domain` via the launcher. Its JSON takes `Profile` (`rc4` or `aes`) and the observed `HomeDomainSid`. Exit 0 requires both clients to pass the service, session enctype and PAC assertions. Exit 14 reports that both got KDC error 14 during TGS. Exit 15 reports that both got KDC error 14 during AS. Collect `windows-audit.ps1` output from both domain aliases.
5. Run `"$fixture/windows-vm.sh" stop "$run"` and use the `status` action to confirm both overlays are off. Discard the run directory and its synthetic credentials after collecting the filtered evidence.
