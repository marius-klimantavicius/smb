using System.Net;
using Smb.Authentication;
using Smb.Cryptography;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.FileSystemInformation;
using static Smb.Wire.WireConstants;

internal static class MultiProtocolFiles
{
    private const string WindowsOffer = "\u0002NT LM 0.12\0\u0002SMB 2.002\0\u0002SMB 2.???\0";
    private static readonly WireId NoFile = new(Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));

    public static async Task RunAsync()
    {
        using var scratch = new Scratch();
        var accounts = new MemoryCredentials();
        accounts.Add("TEST", "alice", "secret");
        var shares = new[] { new DiskShare("share", new LocalBackend(scratch.Path)) };
        var authentication = NtlmServer.CreateFactory(accounts, "FILESRV");
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new(IPAddress.Loopback, 0),
            Shares = shares,
            Authentication = authentication,
            RequireSigning = true
        });
        var serving = server.ListenAndServeAsync();
        try
        {
            await WorkflowAsync(server, scratch.Path);
            await ExpectDisconnectAsync(server, "\u0002NT LM 0.12\0");
            await ExpectDisconnectAsync(server, WindowsOffer + "\u0002unterminated");
            await using var limitedPeer = await Peer.ConnectAsync(server);
            await limitedPeer.SendMultiProtocolNegotiateAsync("\u0002SMB 2.002\0");
            var limited = await limitedPeer.ReceiveAsync();
            Check(limited.Header.Status == StatusSuccess &&
                ReadUInt16LittleEndian(limited.Body[4..]) == DialectSMB202 &&
                ReadUInt32LittleEndian(limited.Body[24..]) == 0, "SMB 2.0.2 bootstrap");
        }
        finally
        {
            await server.DisposeAsync();
            await serving;
        }

        await using var encrypted = new SmbServer(new SmbServerOptions
        {
            EndPoint = new(IPAddress.Loopback, 0),
            Shares = shares,
            Authentication = authentication,
            RequireEncryption = true
        });
        var servingEncrypted = encrypted.ListenAndServeAsync();
        try
        {
            await ExpectDisconnectAsync(encrypted, "\u0002SMB 2.002\0");
            await using var peer = await Peer.ConnectAsync(encrypted);
            await peer.SendMultiProtocolNegotiateAsync(WindowsOffer);
            Check(ReadUInt16LittleEndian((await peer.ReceiveAsync()).Body[4..]) == DialectWildcard, "encrypted bootstrap");
            await peer.NegotiateAsync([DialectSMB202, DialectSMB21], SigningEnabled, default, 0, StatusNotSupported);
        }
        finally
        {
            await encrypted.DisposeAsync();
            await servingEncrypted;
        }
    }

    private static async Task WorkflowAsync(SmbServer server, string root)
    {
        await using var peer = await Peer.ConnectAsync(server);
        await peer.SendMultiProtocolNegotiateAsync(WindowsOffer);
        var wildcard = await peer.ReceiveAsync();
        Check(wildcard.Header is { Command: CmdNegotiate, MessageId: 0, Status: StatusSuccess, Credit: >= 1,
                Flags: FlagServerToRedir, SessionId: 0, TreeId: 0 } &&
            ReadUInt16LittleEndian(wildcard.Body[4..]) == DialectWildcard &&
            ReadUInt16LittleEndian(wildcard.Body[2..]) == (SigningRequired | SigningEnabled),
            "SMB2 wildcard response to the legacy wrapper");

        var selected = await peer.NegotiateAsync([DialectSMB202, DialectSMB21, DialectSMB30, DialectSMB302, DialectSMB311],
            SigningRequired, new WireId(Guid.NewGuid().ToByteArray()), CapLargeMTU | CapEncryption);
        Check(selected.Header.MessageId == 1 && ReadUInt16LittleEndian(selected.Body[4..]) == DialectSMB302 &&
            selected.Body[8..24].SequenceEqual(wildcard.Body[8..24]), "final negotiation");
        await peer.TreeConnectAsync("share", StatusUserSessionDeleted);

        using var ntlm = new NtlmInitiator("alice", "secret", "TEST");
        var challenge = await peer.SetupAsync(ntlm.Negotiate(), StatusMoreProcessingRequired);
        Check(challenge.Body[8..].StartsWith("NTLMSSP\0"u8), "raw NTLM challenge");
        var authenticated = await peer.SetupAsync(ntlm.Authenticate(challenge.Body[8..]), StatusSuccess);
        peer.Signer = new SmbSigner(SmbKeyDerivation.DeriveSigningKey(ntlm.SessionKey!));
        Check(authenticated.Body[2..4].SequenceEqual(new byte[2]) && authenticated.Body.Length == 8,
            "raw NTLM completion without guest, null, or encryption flags");
        CheckSigned(peer, authenticated, "session setup");

        var ipc = await peer.TreeConnectAsync("IPC$");
        Check(ipc.Body[2] == ShareTypePipe, "IPC tree type");
        CheckSigned(peer, await peer.IoctlAsync(FSCTLDfsGetReferrals, NoFile, [4, 0, 0, 0],
            StatusFsDriverRequired), "no DFS on an ordinary server");
        CheckSigned(peer, await peer.SendAsync(CmdTreeDisconnect, [4, 0, 0, 0]), "disconnect IPC tree");
        CheckSigned(peer, await peer.TreeConnectAsync("share"), "connect disk tree");

        const string name = "redirector.bin";
        byte[] create = Peer.CreateBody(name, FileCreate);
        WriteUInt32LittleEndian(create.AsSpan(24), 0x4000_0000); // GENERIC_WRITE
        await peer.SendAsync(CmdCreate, create, signed: false, expectedStatus: StatusAccessDenied);
        string backingFile = Path.Combine(root, name);
        Check(!File.Exists(backingFile), "unsigned create left no file");
        var created = await peer.SendAsync(CmdCreate, create);
        CheckSigned(peer, created, "exclusive create with write access");
        var file = new WireId(created.Body[64..80]);
        byte[] payload = [0, 25, 0xcc, 0xff];
        var written = await peer.WriteAsync(file, payload);
        Check(ReadUInt32LittleEndian(written.Body[4..]) == payload.Length, "write length");
        CheckSigned(peer, written, "write");
        CheckSigned(peer, await peer.FlushAsync(file), "flush");
        CheckSigned(peer, await peer.CloseAsync(file), "close after write");
        await peer.FlushAsync(file, StatusInvalidHandle);

        var reopened = await peer.CreateAsync(name, FileOpen);
        CheckSigned(peer, reopened, "reopen");
        file = new WireId(reopened.Body[64..80]);
        byte[] query = new byte[40];
        WriteUInt16LittleEndian(query, 41);
        query[2] = InfoFile;
        query[3] = FileNetworkOpenInformation;
        WriteUInt32LittleEndian(query.AsSpan(4), 56);
        ((ReadOnlySpan<byte>)file).CopyTo(query.AsSpan(24));
        var metadata = await peer.SendAsync(CmdQueryInfo, query);
        Check(ReadUInt64LittleEndian(metadata.Body[48..]) == (ulong)payload.Length, "buffer-free QUERY_INFO");
        CheckSigned(peer, metadata, "query info");

        var read = await peer.ReadAsync(file, (uint)payload.Length);
        Check(read.Body[16..].SequenceEqual(payload), "reopened file bytes");
        CheckSigned(peer, read, "read");
        using (var backing = new FileStream(backingFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            var actual = new byte[payload.Length];
            backing.ReadExactly(actual);
            Check(actual.AsSpan().SequenceEqual(payload) && backing.ReadByte() == -1, "backing file bytes");
        }
        CheckSigned(peer, await peer.SetInfoAsync(file, FileDispositionInformation, [1]), "delete disposition");
        CheckSigned(peer, await peer.CloseAsync(file), "close and remove");
        Check(!File.Exists(backingFile), "backing file removed");
        CheckSigned(peer, await peer.SendAsync(CmdTreeDisconnect, [4, 0, 0, 0]), "unmap");
        CheckSigned(peer, await peer.SendAsync(CmdLogoff, [4, 0, 0, 0]), "logoff");
    }

    private static async Task ExpectDisconnectAsync(SmbServer server, string offers)
    {
        await using var peer = await Peer.ConnectAsync(server);
        await peer.SendMultiProtocolNegotiateAsync(offers);
        try { await peer.ReceiveAsync(); }
        catch (EndOfStreamException) { return; }
        throw new InvalidOperationException("Expected the server to disconnect without answering the dialect offer.");
    }

    private static void CheckSigned(Peer peer, Peer.Reply reply, string operation) =>
        Check((reply.Header.Flags & FlagSigned) != 0 && peer.Signer!.Verify(reply.Packet), operation);

    private static void Check(bool condition, string operation)
    {
        if (!condition)
            throw new InvalidOperationException($"Multi-protocol SMB file workflow failed at {operation}.");
    }
}
