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
        var pipes = new PipeBackend();
        pipes.Register("echo", input => input);
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", new LocalBackend(scratch.Path)), new DiskShare("pipes", pipes)],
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

    public static async Task CompareAsync(EndPoint endpoint, string root, ushort securityMode, bool pinnedGo = false)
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
            WriteUInt16LittleEndian(expected.AsSpan(22), pinnedGo ? DialectSMB302 : dialect);
            await CheckControlAsync(peer, FSCTLValidateNegotiateInfo, validate, 24, expected, legacyFields: pinnedGo);
            await CheckControlAsync(peer, FSCTLQueryNetworkInterfaceInfo, [], 4096, []);
            byte[] name = Encoding.Unicode.GetBytes("srvsvc");
            byte[] wait = new byte[14 + name.Length];
            WriteUInt32LittleEndian(wait.AsSpan(8), (uint)name.Length);
            name.CopyTo(wait, 14);
            await CheckControlAsync(peer, FSCTLPipeWait, wait, 0, []);
            var opened = await peer.CreateAsync("srvsvc", FileOpen);
            await peer.CloseAsync(new WireId(opened.Body[64..80]));
            if (dialect == DialectSMB302)
                await CheckSrvsvcTransceiveAsync(peer, pinnedGo);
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
            if (dialect == DialectSMB302)
                await CheckEchoTransceiveAsync(peer);
            await peer.SendAsync(CmdLogoff, [4, 0, 0, 0]);
            Console.WriteLine($"Signed SMB 0x{dialect:X4} filesystem controls passed, security mode 0x{securityMode:X4}.");
        }
    }

    private static async Task CheckSrvsvcTransceiveAsync(Peer peer, bool pinnedGo)
    {
        byte[] bind = Convert.FromHexString("05000b03100000004800000000000000b810b810000000000100000000000100" +
            "c84f324b7016d30112785a47bf6ee18803000000045d888aeb1cc9119fe808002b10486002000000");
        byte[] enumerate = Convert.FromHexString("05000003100000004c000000000000003400000000000f0000000200040000000000000004000000" +
            "41003dd8c4dc00000100000001000000040002000000000000000000ffffffff00000000");
        byte[] ack = Convert.FromHexString(
            (pinnedGo
                ? "05000c03100000003800000000000000d016d016b653000000002800"
                : "05000c03100000004400000000000000d016d016b65300000d005c504950455c7372767376630000") +
            "0100000000000000045d888aeb1cc9119fe808002b10486002000000");
        byte[] shares = Convert.FromHexString(
            "0500020310000000ec00000000000000d400000000000000010000000100000000000200" +
            (pinnedGo
                ? "0000000000000000030000000400020003000000" +
                  "08000200000000000c00020010000200000000001400020018000200000000001c000200"
                : "030000000400020003000000" +
                  "08000200030000800c00020010000200000000001400020018000200030000001c000200") +
            "050000000000000005000000490050004300240000000000" +
            "0b000000000000000b000000520065006d006f0074006500200049005000430000000000" +
            "06000000000000000600000073006800610072006500000001000000000000000100000000000000" +
            "06000000000000000600000070006900700065007300000001000000000000000100000000000000" +
            (pinnedGo ? "03000000" : "030000000000000000000000"));
        (uint Bind, uint Enumeration)[] limits =
            [(16, 16), ((uint)ack.Length, (uint)shares.Length), ((uint)ack.Length + 8, 256)];
        uint callId = 1;
        foreach (var (bindLimit, enumerationLimit) in limits)
        {
            var pipe = await OpenFileAsync(peer, "srvsvc", 3);
            WriteUInt32LittleEndian(bind.AsSpan(12), callId);
            WriteUInt32LittleEndian(ack.AsSpan(12), callId++);
            await CheckTransceiveAndEmptyReadAsync(peer, pipe, bind, bindLimit, ack, "SRVSVC bind");
            WriteUInt32LittleEndian(enumerate.AsSpan(12), callId);
            WriteUInt32LittleEndian(shares.AsSpan(12), callId++);
            await CheckTransceiveAndEmptyReadAsync(peer, pipe, enumerate, enumerationLimit, shares, "SRVSVC enumeration");
            await peer.CloseAsync(pipe);
        }
    }

    private static async Task CheckEchoTransceiveAsync(Peer peer)
    {
        await peer.TreeConnectAsync("pipes");
        var pipe = await OpenFileAsync(peer, "echo", 3);
        byte[] input = [0x31, 0, 0xfe, 0x41, 0xa5];
        foreach (uint limit in new uint[] { 2, 5, 8 })
            await CheckTransceiveAndEmptyReadAsync(peer, pipe, input, limit, input, "echo");

        byte[] buffered = [0x80, 0x81, 0x82];
        byte[] queued = [0x11, 0x21];
        CheckSignedReply(peer, await peer.WriteAsync(pipe, buffered));
        await CheckPipeReadAsync(peer, pipe, 1, buffered[..1]);
        CheckSignedReply(peer, await peer.WriteAsync(pipe, queued));
        await CheckControlAsync(peer, FSCTLPipeTransceive, input, 2, input, pipe);
        await CheckPipeReadAsync(peer, pipe, 4096, buffered[1..]);
        await CheckPipeReadAsync(peer, pipe, 4096, queued);
        await CheckPipeReadAsync(peer, pipe, 4096, []);
        Console.WriteLine("Echo transceive preserved the two unread bytes and the independently queued two-byte reply.");
        await peer.CloseAsync(pipe);
        await peer.SendAsync(CmdTreeDisconnect, [4, 0, 0, 0]);
    }

    private static async Task CheckTransceiveAndEmptyReadAsync(Peer peer, WireId pipe, byte[] input,
        uint limit, byte[] output, string name)
    {
        await CheckControlAsync(peer, FSCTLPipeTransceive, input, limit, output, pipe);
        await CheckPipeReadAsync(peer, pipe, 4096, []);
        Console.WriteLine($"{name} requested {limit} bytes, received {output.Length} bytes, follow-up READ returned STATUS_END_OF_FILE.");
    }

    private static async Task CheckPipeReadAsync(Peer peer, WireId pipe, uint count, byte[] output)
    {
        var reply = await peer.ReadAsync(pipe, count, expectedStatus: output.Length == 0 ? StatusEndOfFile : StatusSuccess);
        CheckSignedReply(peer, reply);
        if (output.Length == 0)
        {
            Check(reply.Body.SequenceEqual(new byte[] { 9, 0, 0, 0, 0, 0, 0, 0 }), "pipe READ EOF body");
            return;
        }

        Check(reply.Body.Length == 16 + output.Length && ReadUInt16LittleEndian(reply.Body) == 17 &&
            reply.Body[2] == HeaderSize + 16 && ReadUInt32LittleEndian(reply.Body[4..]) == output.Length &&
            reply.Body[16..].SequenceEqual(output), "pipe READ data");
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

    private static async Task CheckControlAsync(Peer peer, uint code, byte[] input, uint limit, byte[] output,
        WireId? id = null, bool legacyFields = true)
    {
        WireId fileId = id ?? NoFile;
        var reply = await peer.IoctlAsync(code, fileId, input, maximumOutput: limit);
        CheckSignedReply(peer, reply);
        byte[] expected = new byte[48 + output.Length];
        WriteUInt16LittleEndian(expected, 49);
        WriteUInt32LittleEndian(expected.AsSpan(4), code);
        ((ReadOnlySpan<byte>)fileId).CopyTo(expected.AsSpan(8));
        if (output.Length != 0)
        {
            WriteUInt32LittleEndian(expected.AsSpan(32), HeaderSize + 48);
            WriteUInt32LittleEndian(expected.AsSpan(36), (uint)output.Length);
            output.CopyTo(expected, 48);
        }
        if (legacyFields)
            WriteUInt32LittleEndian(expected.AsSpan(40), limit);
        else
            WriteUInt32LittleEndian(expected.AsSpan(24), HeaderSize + 48);
        Check(reply.Body.SequenceEqual(expected), $"IOCTL 0x{code:X8} response body at output limit {limit}");
    }

    private static void CheckSignedReply(Peer peer, Peer.Reply reply)
    {
        Check(reply.Header.Flags == (FlagServerToRedir | FlagSigned) && peer.Signer!.Verify(reply.Packet) &&
            reply.Header.SessionId == peer.SessionId && reply.Header.TreeId == peer.TreeId, "signed response header");
    }

    private static void Check(bool condition, string field)
    {
        if (!condition)
            throw new InvalidDataException($"Filesystem control mismatch in {field}.");
    }
}
