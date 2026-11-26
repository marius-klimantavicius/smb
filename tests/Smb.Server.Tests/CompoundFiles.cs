using System.Net;
using Smb.Authentication;
using Smb.Cryptography;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.WireConstants;

internal static class CompoundFiles
{
    private const string FileName = "compound.bin";
    private const string Domain = "TEST";
    private const string User = "alice";
    private const string Password = "secret";
    private static readonly byte[] Payload = [0x00, 0x41, 0xff, 0x0a, 0x7e];
    private static readonly byte[] DiskBytes = [0, 0, .. Payload];
    private static readonly WireId InheritedFileId = new(Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));

    public static async Task RunAsync()
    {
        await RunManagedAsync(signingRequired: false);
        await RunManagedAsync(signingRequired: true);
    }

    private static async Task RunManagedAsync(bool signingRequired)
    {
        using var scratch = new Scratch();
        var accounts = new MemoryCredentials();
        accounts.Add(Domain, User, Password);
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", new LocalBackend(scratch.Path))],
            Authentication = NtlmServer.CreateFactory(accounts, "SRV"),
            RequireSigning = signingRequired
        });
        var listening = server.ListenAndServeAsync();
        try
        {
            await using var peer = await Peer.ConnectAsync(server);
            await AuthenticateAsync(peer);
            await RunWorkflowsAsync(peer, scratch.Path, signingRequired, pinnedGo: false);
        }
        finally
        {
            await server.DisposeAsync();
            await listening;
        }
    }

    public static async Task CompareGoAsync(IPEndPoint endpoint, string root)
    {
        await using (var peer = await Peer.ConnectAsync(endpoint))
        {
            await AuthenticateAsync(peer);
            await RunWorkflowsAsync(peer, root, sign: false, pinnedGo: true);
        }

        await using (var peer = await Peer.ConnectAsync(endpoint))
        {
            await AuthenticateAsync(peer);
            string path = Path.Combine(root, FileName);
            var write = BuildWrite(peer, InheritedFileId, inheritHeaderIds: true);
            await ExpectGoFailureAsync(peer, write, CmdCreate, StatusAccessDenied, sign: true);
            Check(!File.Exists(path), "Go rejected signed CREATE before creating the file");

            var explicitId = OpenId(peer, 1);
            write = BuildWrite(peer, InheritedFileId, inheritHeaderIds: false);
            await ExpectGoFailureAsync(peer, write, CmdQueryInfo, StatusInvalidHandle);
            Check(File.ReadAllBytes(path).AsSpan().SequenceEqual(DiskBytes), "Go completed WRITE before rejecting the QUERY_INFO placeholder");
            await peer.CloseAsync(explicitId);

            var signedRead = BuildRead(peer, inheritHeaderIds: true, deleteOnClose: true);
            await ExpectGoFailureAsync(peer, signedRead, CmdCreate, StatusAccessDenied, sign: true);
            Check(File.ReadAllBytes(path).AsSpan().SequenceEqual(DiskBytes), "Go rejected signed CREATE before opening for delete-on-close");

            var read = BuildRead(peer, inheritHeaderIds: true, deleteOnClose: false);
            await ExpectGoFailureAsync(peer, read, CmdRead, StatusUserSessionDeleted);
            await peer.CloseAsync(OpenId(peer, 2));
            File.Delete(path);
            await DisconnectAsync(peer);
        }
    }

    private static async Task AuthenticateAsync(Peer peer)
    {
        var negotiate = await peer.NegotiateAsync(DialectSMB302);
        Check(ReadUInt16LittleEndian(negotiate.Body[4..]) == DialectSMB302, "negotiated SMB 3.0.2");
        using var ntlm = new NtlmInitiator(User, Password, Domain);
        var spnego = new SpnegoInitiator(ntlm);
        var challenge = await peer.SetupAsync(spnego.Negotiate(), StatusMoreProcessingRequired);
        var completed = await peer.SetupAsync(spnego.Authenticate(challenge.Body[8..]), StatusSuccess);
        spnego.Complete(completed.Body[8..]);
        peer.Signer = new SmbSigner(SmbKeyDerivation.DeriveSigningKey(spnego.SessionKey!));
        Check(peer.SessionId != 0 && peer.Signer.Verify(completed.Packet), "signed NTLMv2 session setup");
        var firstTree = await peer.TreeConnectAsync("share");
        var secondTree = await peer.TreeConnectAsync("share");
        Check(peer.TreeId != firstTree.Header.TreeId && peer.Signer.Verify(secondTree.Packet), "signed tree connect with a distinct tree ID");
    }

    private static async Task RunWorkflowsAsync(Peer peer, string root, bool sign, bool pinnedGo)
    {
        string path = Path.Combine(root, FileName);
        var firstId = OpenId(peer, 1);
        var write = BuildWrite(peer, sign ? InheritedFileId : firstId, inheritHeaderIds: sign);
        var response = await ExchangeAsync(peer, write, sign);
        int start = 0;
        CheckCreate(CheckSegment(peer, response, write[0], ref start, 89, pinnedGo), firstId, FileOverwritten, 0);
        var written = CheckSegment(peer, response, write[1], ref start, 16, pinnedGo);
        Check(ReadUInt16LittleEndian(written) == 17 && ReadUInt32LittleEndian(written[4..]) == Payload.Length &&
            IsZero(written[2..4]) && IsZero(written[8..]), "WRITE count and reserved fields");
        int queryStart = start;
        var query = CheckSegment(peer, response, write[2], ref start, 32, pinnedGo);
        Check(ReadUInt16LittleEndian(query) == 9 && ReadUInt16LittleEndian(query[2..]) == queryStart + 72 &&
            ReadUInt32LittleEndian(query[4..]) == 24, "QUERY_INFO frame offset and length");
        Check(ReadUInt64LittleEndian(query[8..]) == (ulong)DiskBytes.Length &&
            ReadUInt64LittleEndian(query[16..]) == (ulong)DiskBytes.Length &&
            ReadUInt32LittleEndian(query[24..]) == 1 && IsZero(query[28..]), "QUERY_INFO standard file information after WRITE");
        CheckClose(CheckSegment(peer, response, write[3], ref start, 60, pinnedGo, last: true));
        Check(File.ReadAllBytes(path).AsSpan().SequenceEqual(DiskBytes), "exact on-disk bytes after WRITE and CLOSE");
        await peer.CloseAsync(firstId, StatusInvalidHandle);

        var secondId = OpenId(peer, 2);
        var read = BuildRead(peer, inheritHeaderIds: sign, deleteOnClose: true);
        response = await ExchangeAsync(peer, read, sign);
        start = 0;
        CheckCreate(CheckSegment(peer, response, read[0], ref start, 89, pinnedGo), secondId, FileOpened, DiskBytes.Length);
        int readStart = start;
        var data = CheckSegment(peer, response, read[1], ref start, 16 + Payload.Length, pinnedGo);
        Check(ReadUInt16LittleEndian(data) == 17 && ReadUInt16LittleEndian(data[2..]) == readStart + 80 &&
            ReadUInt32LittleEndian(data[4..]) == Payload.Length && IsZero(data[8..16]) &&
            data[16..].SequenceEqual(Payload), "READ frame offset, short count, and exact payload");
        CheckClose(CheckSegment(peer, response, read[2], ref start, 60, pinnedGo, last: true));
        Check(!File.Exists(path), "related CLOSE applied delete-on-close");
        await peer.CloseAsync(secondId, StatusInvalidHandle);

        // With no following header the same fixed bodies are one byte below the pinned minimum.
        await peer.SendAsync(CmdRead, read[1][HeaderSize..], signed: sign, expectedStatus: StatusInvalidParameter);
        await peer.SendAsync(CmdQueryInfo, write[2][HeaderSize..], signed: sign, expectedStatus: StatusInvalidParameter);
        await DisconnectAsync(peer);
        Console.WriteLine(pinnedGo ? "Pinned Go completed both file compounds" :
            $"Managed server completed both file compounds (request signing {sign})");
    }

    private static byte[][] BuildWrite(Peer peer, WireId queryId, bool inheritHeaderIds)
    {
        // The variable input buffer is empty even though StructureSize includes its first byte.
        byte[] query = new byte[40];
        WriteUInt16LittleEndian(query, 41);
        query[2] = InfoFile;
        query[3] = FileStandardInfoClass;
        WriteUInt32LittleEndian(query.AsSpan(4), 24);
        ((ReadOnlySpan<byte>)queryId).CopyTo(query.AsSpan(24));
        return
        [
            peer.Build(CmdCreate, Peer.CreateBody(FileName, FileOverwriteIf)),
            Related(peer, CmdWrite, Peer.WriteBody(InheritedFileId, Payload, offset: 2), inheritHeaderIds),
            Related(peer, CmdQueryInfo, query, inheritHeaderIds),
            PostQueryClose(peer, inheritHeaderIds)
        ];
    }

    private static byte[][] BuildRead(Peer peer, bool inheritHeaderIds, bool deleteOnClose)
    {
        // Direct TCP READ has no channel information buffer.
        byte[] read = new byte[48];
        WriteUInt16LittleEndian(read, 49);
        WriteUInt32LittleEndian(read.AsSpan(4), 16);
        WriteUInt64LittleEndian(read.AsSpan(8), 2);
        ((ReadOnlySpan<byte>)InheritedFileId).CopyTo(read.AsSpan(16));
        return
        [
            peer.Build(CmdCreate, Peer.CreateBody(FileName, FileOpen, deleteOnClose ? FileDeleteOnClose : 0)),
            Related(peer, CmdRead, read, inheritHeaderIds),
            PostQueryClose(peer, inheritHeaderIds)
        ];
    }

    private static byte[] PostQueryClose(Peer peer, bool inheritHeaderIds)
    {
        var body = Peer.CloseBody(InheritedFileId);
        WriteUInt16LittleEndian(body.AsSpan(2), CloseFlagPostQueryAttrib);
        return Related(peer, CmdClose, body, inheritHeaderIds);
    }

    private static byte[] Related(Peer peer, ushort command, byte[] body, bool inheritHeaderIds)
    {
        byte[] packet = peer.Build(command, body, FlagRelatedOps);
        if (inheritHeaderIds)
            packet.AsSpan(36, 12).Fill(0xff);
        return packet;
    }

    private static async Task<byte[]> ExchangeAsync(Peer peer, byte[][] requests, bool sign)
    {
        for (int i = 0; i < requests.Length; i++)
            WriteUInt16LittleEndian(requests[i].AsSpan(6), 1);
        byte[] packet = requests[^1];
        for (int i = requests.Length - 2; i >= 0; i--)
            packet = Peer.Compound(requests[i], packet);

        if (sign)
        {
            int start = 0;
            foreach (var request in requests)
            {
                int next = (int)ReadUInt32LittleEndian(request.AsSpan(20));
                int length = next == 0 ? request.Length : next;
                peer.Signer!.SignClient(packet.AsSpan(start, length));
                start += length;
            }
        }
        await peer.WritePacketAsync(packet);
        return (await peer.ReceiveAsync()).Packet;
    }

    private static ReadOnlySpan<byte> CheckSegment(Peer peer, byte[] frame, byte[] request, ref int start,
        int bodyLength, bool pinnedGo, bool last = false)
    {
        var header = new Header();
        header.Parse(frame.AsSpan(start));
        ushort command = ReadUInt16LittleEndian(request.AsSpan(12));
        Check(header.Command == command && header.Status == StatusSuccess,
            $"command 0x{command:X4} expected STATUS_SUCCESS, got 0x{header.Status:X8}");
        uint expectedFlags = FlagServerToRedir | FlagSigned | (start == 0 ? 0 : FlagRelatedOps);
        Check(header.StructureSize == HeaderSize && header.Flags == expectedFlags &&
            header.CreditCharge == 1 && header.Credit == 1 && ReadUInt32LittleEndian(frame.AsSpan(start + 32)) == 0 &&
            header.MessageId == ReadUInt64LittleEndian(request.AsSpan(24)) &&
            header.TreeId == peer.TreeId && header.SessionId == peer.SessionId, $"command 0x{command:X4} header fields");

        int unpadded = HeaderSize + bodyLength;
        int length = last ? unpadded : (unpadded + 7) & ~7;
        Check(header.NextCommand == (last ? 0 : length) && (last ? frame.Length == start + length : frame.Length > start + length),
            $"command 0x{command:X4} next offset and frame length");
        var segment = frame.AsSpan(start, length);
        Check(IsZero(segment[unpadded..]), $"command 0x{command:X4} zero padding");
        bool verifiesOnWire = peer.Signer!.Verify(segment.ToArray());
        Check(verifiesOnWire == (!pinnedGo || last), $"command 0x{command:X4} signature on the transmitted bytes");
        if (pinnedGo && !last)
        {
            // Go signs before adjusting NextCommand and adding padding for the following response.
            byte[] beforeAlignment = segment[..unpadded].ToArray();
            request.AsSpan(20, 4).CopyTo(beforeAlignment.AsSpan(20));
            Check(peer.Signer.Verify(beforeAlignment), $"command 0x{command:X4} Go signature before response alignment");
        }
        Console.WriteLine($"  command 0x{command:X4}, message {header.MessageId}, start {start}, next {header.NextCommand}, padding {length - unpadded}");
        start += length;
        return segment.Slice(HeaderSize, bodyLength);
    }

    private static void CheckCreate(ReadOnlySpan<byte> body, WireId id, uint action, int size)
    {
        Check(ReadUInt16LittleEndian(body) == 89 && IsZero(body[2..4]) && ReadUInt32LittleEndian(body[4..]) == action &&
            ReadUInt64LittleEndian(body[40..]) == (ulong)size && ReadUInt64LittleEndian(body[48..]) == (ulong)size &&
            ReadUInt32LittleEndian(body[56..]) == 0x20 && IsZero(body[60..64]) &&
            new WireId(body[64..80]).Equals(id) && IsZero(body[80..]), "CREATE action, size, attributes, FileId and empty contexts");
    }

    private static void CheckClose(ReadOnlySpan<byte> body)
    {
        Check(ReadUInt16LittleEndian(body) == 60 && ReadUInt16LittleEndian(body[2..]) == CloseFlagPostQueryAttrib &&
            IsZero(body[4..8]) && ReadUInt64LittleEndian(body[40..]) == (ulong)DiskBytes.Length &&
            ReadUInt64LittleEndian(body[48..]) == (ulong)DiskBytes.Length &&
            ReadUInt32LittleEndian(body[56..]) == 0x20, "CLOSE returned post-query size and attributes");
    }

    private static WireId OpenId(Peer peer, uint counter)
    {
        Span<byte> id = stackalloc byte[16];
        WriteUInt64LittleEndian(id, peer.SessionId);
        WriteUInt32LittleEndian(id[8..], peer.TreeId);
        WriteUInt32LittleEndian(id[12..], counter);
        return new WireId(id);
    }

    private static async Task ExpectGoFailureAsync(Peer peer, byte[][] requests, ushort command, uint status, bool sign = false)
    {
        var frame = await ExchangeAsync(peer, requests, sign);
        int start = 0;
        foreach (var request in requests)
        {
            var header = new Header();
            header.Parse(frame.AsSpan(start));
            Check(header.Command == ReadUInt16LittleEndian(request.AsSpan(12)) &&
                header.MessageId == ReadUInt64LittleEndian(request.AsSpan(24)), "Go diagnostic command and message ID");
            Check(header.Status == (header.Command == command ? status : StatusSuccess),
                $"Go diagnostic command 0x{header.Command:X4} returned 0x{header.Status:X8}");
            if (header.Command == command)
            {
                string workflow = requests.Length == 4 ? "write/query" : "read";
                Console.WriteLine($"Pinned Go {workflow} compound (request signing {sign}) first failed at command 0x{command:X4} with status 0x{status:X8}");
                return;
            }
            Check(header.NextCommand >= HeaderSize && header.NextCommand <= frame.Length - start - HeaderSize,
                "Go diagnostic next command");
            start += (int)header.NextCommand;
        }
        throw new InvalidDataException($"Go diagnostic response is missing command 0x{command:X4}");
    }

    private static async Task DisconnectAsync(Peer peer)
    {
        await peer.SendAsync(CmdTreeDisconnect, [4, 0, 0, 0]);
        await peer.SendAsync(CmdLogoff, [4, 0, 0, 0]);
    }

    private static bool IsZero(ReadOnlySpan<byte> bytes) => bytes.IndexOfAnyExcept((byte)0) == -1;

    private static void Check(bool condition, string field)
    {
        if (!condition)
            throw new InvalidDataException($"File compound mismatch: {field}.");
    }
}
