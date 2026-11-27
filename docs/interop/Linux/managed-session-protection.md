# Managed SMB signing and encryption on Linux loopback

On 2026-11-27, the Release host at `f4e150d9735bd046b1c7c8c2f675bf0bc9e62618` served ordinary file I/O over NTLMv2 from both versions of Samba `smbclient` below. Each run offered one dialect, used an ephemeral IPv4 loopback port, and started with an empty local disk share. `put` copied 65,536 bytes to disk, the client retrieved the payload again, and `del` emptied the share. The original, disk, and retrieved bytes all had SHA-256 `7daca2095d0438260fa849183dfc67faa459fdf4936e1bc91eec6b281b27e4c2`. The payload was `bytes(range(256)) * 256`. [Managed and pinned Go client results](../../../tests/Smb.Client.Tests/Reference/dialect-matrix.md#managed-session-protection-fix)

| `smbclient` | Protection | Dialects | File results |
| --- | --- | --- | --- |
| Alpine 4.22.10 (`4.22.10-r0`) | Default or client requires signing | 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1 | `put`, `get`, `tar c` and `del` passed |
| Alpine 4.22.10 | Client and server require encryption | 3.0, 3.0.2, 3.1.1 | `put`, `get`, `tar c` and `del` passed with AES-128-CCM |
| Alpine 4.22.10 | Client and server require encryption, client offers only AES-128-GCM | 3.1.1 | `put`, `get`, `tar c` and `del` passed with AES-128-GCM |
| Ubuntu 4.19.5 (`2:4.19.5+dfsg-4ubuntu9.8`) | Client requires signing | 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1 | `put`, `tar c` and `del` passed. `get` stopped at `getattrib: NT_STATUS_INVALID_NETWORK_RESPONSE` |
| Ubuntu 4.19.5 | Client and server require encryption | 3.0, 3.0.2, 3.1.1 | `put`, `tar c` and `del` passed. `get` stopped at the same attribute query |

File requests and replies were signed in the signing-required runs. In the default runs the clients sent unsigned file requests and the server signed its replies. The encryption profiles returned a signed final SESSION_SETUP with flags `0x0004` and exchanged transforms in both directions. The SMB 3.1.1 NEGOTIATE response conveyed the AES-128-CCM or AES-128-GCM selection in the encryption context. The SMB 3.0 and 3.0.2 `quit` sessions from Ubuntu 4.19.5 also captured `FSCTL_VALIDATE_NEGOTIATE_INFO` inside authenticated AES-128-CCM transforms. The 24-byte control replies matched each connection's NEGOTIATE reply for GUID, security mode `0x0001`, capabilities `0x00000044`, and dialect (`0x0300` or `0x0302`). Both tree connections succeeded on the host configured for a 3.1.1 ceiling. [MS-SMB2 negotiation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/b39f253e-4963-40df-8dff-2f9040ebbeb1) · [MS-SMB2 negotiate validation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/0b7803eb-d561-48a4-8654-327803f59ec6)

The Ubuntu 4.19.5 `get` failure remains at the previously recorded `FileAllInformation` dependency, before READ. Its `tar c` command read the payload over SMB and the archive member matched the backing file. Kerberos and the alternate-name metadata operation were outside this NTLMv2 file I/O replay. [Earlier metadata and Kerberos results](smbclient-bc01904.md)

## Reproduction

Build the Release host and run `ntlm-auth --addr 127.0.0.1:0 --dir "$share_root" --dialect 0311`. Add `--require-encryption` for the encrypted profiles. Use the port printed by the host. Run the fixture commands separately so each result retains its exit status. For the default profile omit `--client-protection`. For the encrypted profile use SMB3_00, SMB3_02, or SMB3_11 and set `protection=encrypt`. The GCM-only probe also used `--option='client smb3 encryption algorithms=AES-128-GCM'`. [Direct TCP observer](observe.py)

```sh
python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(256)) * 256)' > payload.bin
for command in 'quit' 'put payload.bin payload.bin' 'get payload.bin downloaded.bin' \
    'tar c payload.tar payload.bin' 'del payload.bin'; do
    smbclient //127.0.0.1/share -p "$port" -s /dev/null \
        --use-kerberos=off -A "$credentials" --client-protection="$protection" \
        -m "$dialect" --option="client min protocol=$dialect" -c "$command"
    printf '%s exited %s\n' "$command" "$?"
done
tar -xOf payload.tar | sha256sum
sha256sum payload.bin downloaded.bin
```

Use the disposable host fixture credentials `WORKGROUP\alice` and `secret`. Compare the backing file after `put` and before `del`. For the encrypted validation audit, the same loopback relay authenticated the transforms with keys calculated from the captured fixture handshake. [Independent NTLMv2 proof and key calculations](../../../tests/Smb.Client.Tests/Reference/handshake_audit.py)
