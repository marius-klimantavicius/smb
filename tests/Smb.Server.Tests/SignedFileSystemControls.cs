using System.Net;
using System.Text;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.WireConstants;

internal static class SignedFileSystemControls
{
    private static readonly WireId NoFile = new(Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));

    public static async Task RunAsync()
    {
        using var scratch = new Scratch();
        var accounts = new MemoryCredentials();
        accounts.Add("TEST", "alice", "secret");
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", new LocalBackend(scratch.Path))],
            Authentication = NtlmServer.CreateFactory(accounts, "SRV"),
            RequireSigning = true
        });
        var listening = server.ListenAndServeAsync();
        try
        {
            await CompareAsync(server.LocalEndPoint!, scratch.Path, SigningEnabled | SigningRequired);
        }
        finally
        {
            await server.DisposeAsync();
            await listening;
        }
    }

    public static async Task CompareAsync(EndPoint endpoint, string root, ushort securityMode)
    {
        const string fileName = "copy-source.txt";
        const string targetName = "copy-target.txt";
        File.WriteAllText(Path.Combine(root, fileName), "source");
        File.WriteAllText(Path.Combine(root, targetName), "target");
        foreach (ushort dialect in new[] { DialectSMB30, DialectSMB302 })
        {
            await using var peer = await Peer.ConnectAsync(endpoint);
            var clientGuid = new WireId(Guid.NewGuid().ToByteArray());
            var negotiate = await peer.NegotiateAsync([dialect], SigningEnabled, clientGuid, CapLargeMTU);
            Check(ReadUInt16LittleEndian(negotiate.Body[4..]) == dialect &&
                ReadUInt16LittleEndian(negotiate.Body[2..]) == securityMode, "negotiation");
            await peer.AuthenticateNtlmAsync("alice", "secret", "TEST");
            await peer.TreeConnectAsync("IPC$");

            byte[] validate = new byte[26];
            WriteUInt32LittleEndian(validate, CapLargeMTU);
            ((ReadOnlySpan<byte>)clientGuid).CopyTo(validate.AsSpan(4));
            WriteUInt16LittleEndian(validate.AsSpan(20), SigningEnabled);
            WriteUInt16LittleEndian(validate.AsSpan(22), 1);
            WriteUInt16LittleEndian(validate.AsSpan(24), dialect);
            byte[] expected = new byte[24];
            WriteUInt32LittleEndian(expected, CapLargeMTU);
            negotiate.Body.Slice(8, 16).CopyTo(expected.AsSpan(4));
            WriteUInt16LittleEndian(expected.AsSpan(20), securityMode);
            // The pinned server reports its configured maximum even for a 3.0 session.
            WriteUInt16LittleEndian(expected.AsSpan(22), DialectSMB302);
            await CheckControlAsync(peer, FSCTLValidateNegotiateInfo, validate, 24, expected);
            await CheckControlAsync(peer, FSCTLQueryNetworkInterfaceInfo, [], 4096, []);
            byte[] name = Encoding.Unicode.GetBytes("srvsvc");
            byte[] wait = new byte[14 + name.Length];
            WriteUInt32LittleEndian(wait.AsSpan(8), (uint)name.Length);
            name.CopyTo(wait, 14);
            await CheckControlAsync(peer, FSCTLPipeWait, wait, 0, []);
            var opened = await peer.CreateAsync("srvsvc", FileOpen);
            await peer.CloseAsync(new WireId(opened.Body[64..80]));
            await peer.SendAsync(CmdTreeDisconnect, [4, 0, 0, 0]);

            await peer.TreeConnectAsync("share");
            var sourceId = await OpenFileAsync(peer, fileName, 1);  // FILE_READ_DATA
            var targetId = await OpenFileAsync(peer, targetName, 3); // FILE_READ_DATA | FILE_WRITE_DATA
            await CheckUnsupportedAsync(peer, FSCTLSrvRequestResumeKey, sourceId, [], 32);
            // No resume key was issued. Exercise dispatch with an opaque fixture key and one six-byte range.
            byte[] copy = new byte[56];
            "opaque-source-key-000001"u8.CopyTo(copy);
            WriteUInt32LittleEndian(copy.AsSpan(24), 1);
            WriteUInt32LittleEndian(copy.AsSpan(48), 6);
            await CheckUnsupportedAsync(peer, FSCTLSrvCopychunk, targetId, copy, 12);
            await CheckUnsupportedAsync(peer, 0x001480F2, targetId, copy, 12); // FSCTL_SRV_COPYCHUNK_WRITE
            var read = await peer.ReadAsync(targetId, 6);
            Check(read.Body[16..].SequenceEqual("target"u8), "target contents after copy requests");
            await peer.CloseAsync(targetId);
            await peer.CloseAsync(sourceId);
            await peer.SendAsync(CmdTreeDisconnect, [4, 0, 0, 0]);
            await peer.SendAsync(CmdLogoff, [4, 0, 0, 0]);
            Console.WriteLine($"Signed SMB 0x{dialect:X4} filesystem controls passed, security mode 0x{securityMode:X4}.");
        }
    }

    private static async Task<WireId> OpenFileAsync(Peer peer, string name, uint desiredAccess)
    {
        byte[] request = Peer.CreateBody(name, FileOpen);
        WriteUInt32LittleEndian(request.AsSpan(24), desiredAccess);
        var reply = await peer.SendAsync(CmdCreate, request);
        return new WireId(reply.Body[64..80]);
    }

    private static async Task CheckUnsupportedAsync(Peer peer, uint code, WireId id, byte[] input, uint limit)
    {
        var reply = await peer.IoctlAsync(code, id, input, StatusNotSupported, limit);
        CheckSignedReply(peer, reply);
        Check(reply.Body.SequenceEqual(new byte[] { 9, 0, 0, 0, 0, 0, 0, 0 }), $"IOCTL 0x{code:X8} error body");
    }

    private static async Task CheckControlAsync(Peer peer, uint code, byte[] input, uint limit, byte[] output)
    {
        var reply = await peer.IoctlAsync(code, NoFile, input, maximumOutput: limit);
        CheckSignedReply(peer, reply);
        byte[] expected = new byte[48 + output.Length];
        WriteUInt16LittleEndian(expected, 49);
        WriteUInt32LittleEndian(expected.AsSpan(4), code);
        expected.AsSpan(8, 16).Fill(0xff);
        if (output.Length != 0)
        {
            WriteUInt32LittleEndian(expected.AsSpan(32), HeaderSize + 48);
            WriteUInt32LittleEndian(expected.AsSpan(36), (uint)output.Length);
            output.CopyTo(expected, 48);
        }
        // The reference echoes the request's MaxOutputResponse field in its response flags.
        WriteUInt32LittleEndian(expected.AsSpan(40), limit);
        Check(reply.Body.SequenceEqual(expected), $"IOCTL 0x{code:X8} response body");
    }

    private static void CheckSignedReply(Peer peer, Peer.Reply reply)
    {
        Check(reply.Header.Flags == (FlagServerToRedir | FlagSigned) && peer.Signer!.Verify(reply.Packet) &&
            reply.Header.SessionId == peer.SessionId && reply.Header.TreeId == peer.TreeId, "signed IOCTL header");
    }

    private static void Check(bool condition, string field)
    {
        if (!condition)
            throw new InvalidDataException($"Filesystem control mismatch in {field}.");
    }
}
