using System.Net;
using System.Net.Sockets;
using Smb.Authentication;
using Smb.Client;
using Smb.Transport;
using Smb.Wire;
using static Smb.Client.ClientDfsWire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

public sealed partial class ResponseBufferTests
{
    private static void TestDfsReferralWire()
    {
        const string prefix = @"\domain.test\root\link😀";
        const string request = prefix + @"\report.txt";
        const string target = @"\files.test\documents\archive";
        for (ushort version = 1; version <= 4; version++)
        {
            var bytes = EncodeDfsReferral(version, prefix, 2, target);
            var referral = DecodeResponse(bytes, request);
            if (referral.Prefix != prefix || referral.IsInterlink || referral.Targets.Count != 1 || referral.Targets[0].Host != "files.test" || referral.Targets[0].TreePath != @"\\files.test\documents" ||
                referral.Targets[0].RelativePath != "archive")
            {
                throw new InvalidOperationException($"Unexpected DFS version {version} referral.");
            }

            ExpectInvalidReferral(bytes.AsSpan(0, bytes.Length - 2), request);
            Put16(bytes, (ushort)(prefix.Length * 2 - 2));
            ExpectInvalidReferral(bytes, request);
        }

        static void ExpectInvalidReferral(ReadOnlySpan<byte> bytes, string path)
        {
            try
            {
                _ = DecodeResponse(bytes, path);
                throw new InvalidOperationException("Expected an invalid DFS response.");
            }
            catch (SmbInvalidResponseException)
            {
            }
        }
    }

    private static async Task TestDfsNamespaceAsync(CancellationToken token)
    {
        const string domain = @"\domain.test\root";
        const string link = "link😀";
        const uint originIpc = 21, root = 22, intermediate = 23, target = 24, targetIpc = 25;

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        using var initiator = new NtlmInitiator("local", "synthetic", "FIXTURE");
        var dialer = new Dialer { Initiator = initiator, Negotiator = new Negotiator { SpecifiedDialect = SmbDialect.Smb210 } };
        var connecting = dialer.ConnectAsync("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, token);
        await using var originPeer = new DirectTcpConnection(await listener.AcceptSocketAsync(token), DirectTcpRole.Server);
        await Peer.CompleteHandshakeAsync(originPeer, token, capabilities: CapLargeMTU | CapDFS);

        await using var session = await connecting;
        initiator.Dispose();

        var mounting = session.MountAsync(@"\" + domain, token);
        await ExpectDfsTreeAsync(originPeer, @"\\127.0.0.1\IPC$", originIpc, token, shareType: ShareTypePipe);

        var query = await ExpectDfsReferralRequestAsync(originPeer, originIpc, domain, 4096, token);
        await Peer.RespondAsync(originPeer, query, ClientErrorWire.EncodeError(null), token, status: BufferOverflow);
        query = await ExpectDfsReferralRequestAsync(originPeer, originIpc, domain, 8192, token);
        await RespondDfsReferralAsync(originPeer, query, EncodeDfsReferral(2, domain, 3, @"\localhost\offline", @"\localhost\namespace"), token);

        await using var targetPeer = new DirectTcpConnection(await listener.AcceptSocketAsync(token), DirectTcpRole.Server);
        await Peer.CompleteHandshakeAsync(targetPeer, token, capabilities: CapLargeMTU | CapDFS);
        await ExpectDfsTreeAsync(targetPeer, @"\\localhost\offline", 0, token, status: StatusBadNetworkName);
        await ExpectDfsTreeAsync(targetPeer, @"\\localhost\namespace", root, token, isDfs: true);

        var share = await mounting;
        if (share.Path != @"\" + domain)
            throw new InvalidOperationException("The mounted share lost its namespace path.");

        var opening = share.OpenAsync(link + @"\one.txt", token);
        var create = await ExpectDfsCreateAsync(targetPeer, root, $@"\localhost\namespace\{link}\one.txt", token, isDfs: true);
        await Peer.RespondAsync(targetPeer, create, ClientErrorWire.EncodeError(null), token, status: PathNotCovered);
        await ExpectDfsTreeAsync(targetPeer, @"\\localhost\IPC$", targetIpc, token, shareType: ShareTypePipe);
        query = await ExpectDfsReferralRequestAsync(targetPeer, targetIpc, $@"{domain}\{link}\one.txt", 4096, token);
        await RespondDfsReferralAsync(targetPeer, query, EncodeDfsReferral(4, $@"{domain}\{link}", 1, @"\localhost\other\branch"), token);
        await ExpectDfsTreeAsync(targetPeer, @"\\localhost\other", intermediate, token, isDfs: true);
        create = await ExpectDfsCreateAsync(targetPeer, intermediate, @"\localhost\other\branch\one.txt", token, isDfs: true);
        await Peer.RespondAsync(targetPeer, create, ClientErrorWire.EncodeError(null), token, status: PathNotCovered);
        query = await ExpectDfsReferralRequestAsync(targetPeer, targetIpc, @"\localhost\other\branch\one.txt", 4096, token);
        await RespondDfsReferralAsync(targetPeer, query, EncodeDfsReferral(3, @"\localhost\other\branch", 2, @"\localhost\documents\subdir"), token);
        await ExpectDfsTreeAsync(targetPeer, @"\\localhost\documents", target, token);
        create = await ExpectDfsCreateAsync(targetPeer, target, @"subdir\one.txt", token);
        await RespondDfsCreateAsync(targetPeer, create, token);

        var file = await opening;
        if (file.Name != link + @"\one.txt")
            throw new InvalidOperationException("The referred handle lost its namespace path.");

        var buffer = new byte[3];
        var reading = file.ReadAtAsync(buffer, 0, token);
        var read = await Peer.ReceiveAsync(targetPeer, CmdRead, token);
        if (read.Header.TreeId != target || ClientRequestWire.DecodeRead(read.Body.Span).FileId != Peer.FileId)
            throw new InvalidOperationException("READ did not use the referred tree and handle.");

        await Peer.RespondAsync(targetPeer, read, Peer.EncodeBody(writer => WireResponses.ReadResponseAppend(writer, "dfs"u8)), token);
        if (await reading != 3 || !buffer.AsSpan().SequenceEqual("dfs"u8))
            throw new InvalidOperationException("Unexpected data from the referred share.");

        await CloseDfsFileAsync(targetPeer, target, file, token);

        opening = share.OpenAsync(link + @"\two.txt", token);
        create = await ExpectDfsCreateAsync(targetPeer, target, @"subdir\two.txt", token);
        await RespondDfsCreateAsync(targetPeer, create, token);
        await CloseDfsFileAsync(targetPeer, target, await opening, token);

        opening = share.OpenAsync(link + "suffix.txt", token);
        create = await ExpectDfsCreateAsync(targetPeer, root, $@"\localhost\namespace\{link}suffix.txt", token, isDfs: true);
        await RespondDfsCreateAsync(targetPeer, create, token);
        await CloseDfsFileAsync(targetPeer, root, await opening, token);

        var unmounting = share.UnmountAsync(token);
        foreach (var expectedTree in new[] { root, intermediate, target })
        {
            var disconnect = await Peer.ReceiveAsync(targetPeer, CmdTreeDisconnect, token);
            if (disconnect.Header.TreeId != expectedTree)
                throw new InvalidOperationException("Unmount did not disconnect a DFS tree.");

            await Peer.RespondAsync(targetPeer, disconnect, ClientRequestWire.EncodeEmpty(CmdTreeDisconnect), token);
        }

        await unmounting;
        await share.DisposeAsync();

        var missing = session.MountAsync("missing", token);
        await ExpectDfsTreeAsync(originPeer, @"\\127.0.0.1\missing", 0, token, status: StatusBadNetworkName);
        query = await ExpectDfsReferralRequestAsync(originPeer, originIpc, @"\127.0.0.1\missing", 4096, token);
        await Peer.RespondAsync(originPeer, query, ClientErrorWire.EncodeError(null), token, status: NotFound);

        try
        {
            await missing;
            throw new InvalidOperationException("Expected the original mount failure.");
        }
        catch (SmbResponseException error) when (error.Status == StatusBadNetworkName)
        {
        }

        await session.DisposeAsync();

        using var remaining = await targetPeer.ReadMessageAsync(token);
        if (remaining is not null)
            throw new InvalidOperationException("Expected the referred session to close.");
    }

    private static async Task TestUncDiscoveryAsync(CancellationToken token)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        var smbPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var dns = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var initiator = new RecordingInitiator();
        var dialer = new Dialer { Initiator = initiator, Negotiator = new Negotiator { SpecifiedDialect = SmbDialect.Smb210 }, DnsResolvers = [("127.0.0.1", ((IPEndPoint)dns.Client.LocalEndPoint!).Port)] };

        const string unc = @"\\domain.test\apps\share";

        var listing = dialer.GetDfsRootTargetsAsync(unc, smbPort, token);
        await using (var controller = await AnswerRootQueryAsync())
        {
            var targets = await listing;
            if (!targets.SequenceEqual([@"\\localhost\apps", @"\\other.test\apps"]))
                throw new InvalidOperationException("Expected the namespace root targets in referral order.");

            using var remaining = await controller.ReadMessageAsync(token);
            if (remaining is not null)
                throw new InvalidOperationException("Listing targets should release its connection.");
        }

        var opening = dialer.OpenUncAsync(unc, smbPort, token);
        await using var dc = await AnswerRootQueryAsync();
        await using var root = await AcceptAsync();
        await ExpectDfsTreeAsync(root, @"\\localhost\apps", 31, token, isDfs: true);

        var create = await ExpectDfsCreateAsync(root, 31, @"\localhost\apps\share", token, isDfs: true);
        await Peer.RespondAsync(root, create, ClientErrorWire.EncodeError(null), token, status: PathNotCovered);
        await ExpectDfsTreeAsync(root, @"\\localhost\IPC$", 32, token, shareType: ShareTypePipe);

        var linkQuery = await ExpectDfsReferralRequestAsync(root, 32, unc[1..], 4096, token);
        await RespondDfsReferralAsync(root, linkQuery, EncodeDfsReferral(3, unc[1..], 2, @"\localhost\storage\folder"), token);
        await ExpectDfsTreeAsync(root, @"\\localhost\storage", 33, token);
        create = await ExpectDfsCreateAsync(root, 33, "folder", token);
        await RespondDfsCreateAsync(root, create, token);
        await CloseDfsFileAsync(root, 33, await opening, token);

        using var rootRemaining = await root.ReadMessageAsync(token);
        using var dcRemaining = await dc.ReadMessageAsync(token);
        if (rootRemaining is not null || dcRemaining is not null)
            throw new InvalidOperationException("Disposing the UNC handle should close all connections.");

        Assert.Equal(["127.0.0.1", "127.0.0.1", "localhost"], initiator.Hosts);

        var reusable = new RecordingInitiator { HostExchangesCanCreateForOtherHosts = true };
        dialer.Initiator = reusable;

        var ordinary = dialer.OpenUncAsync(@"\\localhost\docs\report", smbPort, token);
        await AnswerDiscoveryAsync("localhost", isDomain: false);

        await using var server = await AcceptAsync();
        await ExpectDfsTreeAsync(server, @"\\localhost\docs", 41, token);
        create = await ExpectDfsCreateAsync(server, 41, "report", token);
        await RespondDfsCreateAsync(server, create, token);

        var file = await ordinary;
        Assert.Equal(["localhost"], reusable.Hosts);

        var exchange = Assert.IsType<NtlmInitiator>(reusable.LastExchange);
        Assert.NotNull(exchange.Session);
        await CloseDfsFileAsync(server, 41, file, token);
        Assert.Throws<ObjectDisposedException>(() => exchange.Clone());

        async Task<DirectTcpConnection> AcceptAsync()
        {
            var peer = new DirectTcpConnection(await listener.AcceptSocketAsync(token), DirectTcpRole.Server);
            await Peer.CompleteHandshakeAsync(peer, token, capabilities: CapLargeMTU | CapDFS);
            return peer;
        }

        async Task<DirectTcpConnection> AnswerRootQueryAsync()
        {
            await AnswerDiscoveryAsync("domain.test", isDomain: true);

            var controller = await AcceptAsync();
            await ExpectDfsTreeAsync(controller, @"\\127.0.0.1\IPC$", 21, token, shareType: ShareTypePipe);

            var query = await ExpectDfsReferralRequestAsync(controller, 21, @"\domain.test\apps", 4096, token);
            await RespondDfsReferralAsync(controller, query, EncodeDfsReferral(3, @"\domain.test\apps", 3, @"\localhost\apps", @"\other.test\apps"), token);
            return controller;
        }

        async Task AnswerDiscoveryAsync(string host, bool isDomain)
        {
            var query = await dns.ReceiveAsync(token);
            var expected = new List<byte>();
            foreach (var label in ("_ldap._tcp.dc._msdcs." + host).Split('.'))
            {
                expected.Add((byte)label.Length);
                expected.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
            }

            expected.AddRange([0, 0, 33, 0, 1]);
            if (!query.Buffer.AsSpan(12).SequenceEqual(expected.ToArray()))
                throw new InvalidOperationException("Expected the AD controller SRV query.");

            var response = new List<byte>(query.Buffer);
            response[2] = 0x81;
            response[3] = isDomain ? (byte)0x80 : (byte)0x83;
            if (isDomain)
            {
                response[7] = 1;

                // One SRV answer, AD LDAP port 389, target 127.0.0.1.
                response.AddRange([0xc0, 12, 0, 33, 0, 1, 0, 0, 0, 60, 0, 17, 0, 0, 0, 0, 1, 133, 3, 49, 50, 55, 1, 48, 1, 48, 1, 49, 0]);
            }

            await dns.SendAsync(response.ToArray(), query.RemoteEndPoint, token);
        }
    }

    private static async Task ExpectDfsTreeAsync(DirectTcpConnection peer, string path, uint id, CancellationToken token, bool isDfs = false, byte shareType = ShareTypeDisk, uint status = StatusSuccess)
    {
        var request = await Peer.ReceiveAsync(peer, CmdTreeConnect, token);
        var fields = new TreeConnectRequest();
        fields.Parse(request.Packet);
        if (Utf16(fields.Path.Span) != path)
            throw new InvalidOperationException($"Expected TREE_CONNECT for {path}.");

        var response = new TreeConnectResponse { ShareType = shareType, Capabilities = isDfs ? 8u : 0u };
        var packet = status == StatusSuccess ? Peer.EncodeBody(response.Append) : ClientErrorWire.EncodeError(null);
        await Peer.RespondAsync(peer, request, packet, token, status: status, treeId: id);
    }

    private static async Task<Message> ExpectDfsReferralRequestAsync(DirectTcpConnection peer, uint tree, string path, uint maximum, CancellationToken token)
    {
        var request = await Peer.ReceiveAsync(peer, CmdIoctl, token);
        var ioctl = ClientRequestWire.DecodeIoctl(request.Body);
        var fileId = ioctl.FileId;
        if (request.Header.TreeId != tree || ioctl.ControlCode != FSCTLDfsGetReferrals || ioctl.Flags != 1 || Convert.ToHexString(fileId) != "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" ||
            ioctl.MaxOutputResponse != maximum || U16(ioctl.Input.Span) != 4 ||
            U16(ioctl.Input.Span[^2..]) != 0 || Utf16(ioctl.Input.Span[2..]) != path)
        {
            throw new InvalidOperationException($"Expected referral request for {path}.");
        }

        return request;
    }

    private static Task RespondDfsReferralAsync(DirectTcpConnection peer, Message request, byte[] response, CancellationToken token)
    {
        var ioctl = ClientRequestWire.DecodeIoctl(request.Body);
        return Peer.RespondAsync(peer, request, ClientResponseWire.EncodeIoctl(ioctl.ControlCode, ioctl.FileId, ioctl.Flags, null, response), token);
    }

    private static async Task<Message> ExpectDfsCreateAsync(DirectTcpConnection peer, uint tree, string path, CancellationToken token, bool isDfs = false)
    {
        var request = await Peer.ReceiveAsync(peer, CmdCreate, token);
        if (request.Header.TreeId != tree || ((request.Header.Flags & FlagDfsOperations) != 0) != isDfs || ClientRequestWire.DecodeCreate(request.Body).Name != path)
            throw new InvalidOperationException($"Expected CREATE for {path} on tree {tree}.");

        return request;
    }

    private static Task RespondDfsCreateAsync(DirectTcpConnection peer, Message request, CancellationToken token)
    {
        var response = new CreateResponse { FileId = Peer.FileId, EndOfFile = 3 };
        return Peer.RespondAsync(peer, request, Peer.EncodeBody(response.Append), token);
    }

    private static async Task CloseDfsFileAsync(DirectTcpConnection peer, uint tree, SmbFile file, CancellationToken token)
    {
        var closing = file.DisposeAsync();
        var request = await Peer.ReceiveAsync(peer, CmdClose, token);
        if (request.Header.TreeId != tree)
            throw new InvalidOperationException("CLOSE did not use the referred tree.");

        await Peer.RespondAsync(peer, request, Peer.EncodeBody(new CloseResponse().Append), token);
        await closing;
    }

    private static byte[] EncodeDfsReferral(ushort version, string prefix, uint flags, params string[] targets)
    {
        var prefixBytes = Utf16(prefix + '\0');
        var addresses = targets.Select(target => Utf16(target + '\0')).ToArray();
        var entrySize = version switch { 1 => 8, 2 => 22, _ => 34 };
        var stringsOffset = 8 + targets.Length * entrySize;
        var bytes = new byte[stringsOffset + addresses.Sum(address => address.Length) + (version == 1 ? 0 : prefixBytes.Length)];
        Put16(bytes, (ushort)(prefix.Length * 2));
        Put16(bytes.AsSpan(2), (ushort)targets.Length);
        Put32(bytes.AsSpan(4), flags);
        if (version != 1)
            prefixBytes.CopyTo(bytes, stringsOffset);

        var addressOffset = stringsOffset + (version == 1 ? 0 : prefixBytes.Length);
        var position = 8;
        foreach (var address in addresses)
        {
            var entry = bytes.AsSpan(position);
            var size = version == 1 ? entrySize + address.Length : entrySize;
            Put16(entry, version);
            Put16(entry[2..], (ushort)size);
            if (flags == 3)
                Put16(entry[4..], 1);
            if (version == 4)
                Put16(entry[6..], 4);

            if (version == 1)
            {
                address.CopyTo(entry[8..]);
            }
            else
            {
                var ttlOffset = version == 2 ? 12 : 8;
                Put32(entry[ttlOffset..], 60);
                Put16(entry[(ttlOffset + 4)..], (ushort)(stringsOffset - position));
                Put16(entry[(ttlOffset + 6)..], (ushort)(stringsOffset - position));
                Put16(entry[(ttlOffset + 8)..], (ushort)(addressOffset - position));
                address.CopyTo(bytes, addressOffset);
                addressOffset += address.Length;
            }

            position += size;
        }

        return bytes;
    }

    private sealed class RecordingInitiator : IAuthenticationInitiator
    {
        public List<string> Hosts { get; } = [];
        public NtlmInitiator? LastExchange { get; private set; }
        public bool HostExchangesCanCreateForOtherHosts { get; init; }
        public string MechanismOid => SpnegoToken.NtlmOid;
        public byte[]? SessionKey => null;

        public RecordingInitiator() { }

        public IAuthenticationInitiator CreateForHost(string host)
        {
            Hosts.Add(host);
            LastExchange = new NtlmInitiator("local", "synthetic", "FIXTURE");
            return LastExchange;
        }

        public ValueTask<byte[]> NegotiateAsync(CancellationToken cancellationToken) => throw new NotSupportedException();

        public ValueTask<byte[]> AuthenticateAsync(ReadOnlyMemory<byte> challenge, CancellationToken cancellationToken) => throw new NotSupportedException();

        public ValueTask CompleteAsync(ReadOnlyMemory<byte> finalToken, CancellationToken cancellationToken) => throw new NotSupportedException();

        public ValueTask<byte[]?> ComputeMicAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken) => throw new NotSupportedException();
    }
}
