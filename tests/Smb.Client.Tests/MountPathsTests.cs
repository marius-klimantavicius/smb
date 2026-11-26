using System.Net;
using System.Text;
using Smb.Authentication;
using Smb.Client;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestMountPathsAsync(CancellationToken token)
    {
        var (socket, server) = await Peer.OpenPairAsync(token);
        await using var transport = server;
        string prefix = $@"\\127.0.0.1:{((IPEndPoint)socket.RemoteEndPoint!).Port}\";
        using var initiator = new NtlmInitiator("local", "synthetic", "FIXTURE");
        var dialer = new Dialer
        {
            Initiator = initiator,
            Negotiator = new Negotiator { SpecifiedDialect = SmbDialect.Smb210 }
        };
        Task<SmbSession> dialing = dialer.DialAsync(socket, token);
        await Peer.CompleteHandshakeAsync(server, token);
        await using SmbSession session = await dialing;

        const string unicode = "Café-漢😀";
        const string qualified = @"\\FiLeSrV\fixture";
        (string Input, bool Normalize, string Path, uint? Status)[] cases =
        [
            ("fixture", true, prefix + "fixture", StatusSuccess),
            ($"./.\\{unicode}", true, prefix + unicode, StatusSuccess),
            (@"\\127.0.0.1\fixture", true, @"\\127.0.0.1\fixture", StatusSuccess),
            ("//FiLeSrV/fixture", true, qualified, StatusSuccess),
            ($".//\\Tést-漢😀/{unicode}", true, $@"\\Tést-漢😀\{unicode}", StatusSuccess),
            (qualified, false, qualified, StatusSuccess),
            (@"fixture\", true, @"fixture\", null),
            ("//FiLeSrV/fixture/", true, qualified + @"\", null),
            ("//FiLeSrV/fixture/subdir", true, qualified + @"\subdir", null),
            ("FiLeSrV/fixture", true, @"FiLeSrV\fixture", null),
            (@"\\\fixture", true, @"\\\fixture", null),
            ("", true, prefix, null),
            (".", true, prefix, null),
            ("//FiLeSrV/fixture", false, prefix + "//FiLeSrV/fixture", null),
            ("./fixture", false, prefix + "./fixture", null),
            ("missing", true, prefix + "missing", StatusBadNetworkName),
            ("Cafe\u0301-漢😀", true, prefix + "Cafe\u0301-漢😀", StatusBadNetworkName)
        ];
        const string invalidName = @"mount path must be a valid share name (\\<server>\<share>)";
        bool previous = SmbPath.NormalizePaths;
        uint nextTreeId = 23;
        try
        {
            foreach (var (input, normalize, expectedPath, status) in cases)
            {
                SmbPath.NormalizePaths = normalize;
                Task<SmbShare> mounting = session.MountAsync(input, token);
                if (status is null)
                {
                    try
                    {
                        await mounting;
                        throw new InvalidOperationException($"Expected a mount path error for '{input}'.");
                    }
                    catch (SmbPathException error) when (error.Operation == "mount" && error.Path == expectedPath &&
                        error.InnerException is ArgumentException { Message: invalidName } &&
                        error.Message == $"mount {expectedPath}: {invalidName}") { }
                    continue;
                }

                Message request = await Peer.ReceiveAsync(server, CmdTreeConnect, token);
                var fields = new TreeConnectRequest();
                fields.Parse(request.Packet);
                if (request.Header.TreeId != 0 || fields.Flags != 0 || U16(request.Body.Span[4..]) != HeaderSize + 8 ||
                    !fields.Path.Span.SequenceEqual(Encoding.Unicode.GetBytes(expectedPath)))
                    throw new InvalidOperationException($"Expected TREE_CONNECT for '{expectedPath}'.");

                if (status != StatusSuccess)
                {
                    await Peer.RespondAsync(server, request, ClientErrorWire.EncodeError(null), token, status: status.Value);
                    try
                    {
                        await mounting;
                        throw new InvalidOperationException($"Expected STATUS_BAD_NETWORK_NAME for '{input}'.");
                    }
                    catch (SmbResponseException error) when (error.Status == status) { }
                    continue;
                }

                uint treeId = nextTreeId++;
                var reply = new TreeConnectResponse { ShareType = ShareTypeDisk };
                await Peer.RespondAsync(server, request, Peer.EncodeBody(reply.Append), token, treeId: treeId);
                SmbShare share = await mounting;
                if (share.Path != expectedPath)
                    throw new InvalidOperationException($"Expected the mounted tree path '{expectedPath}', got '{share.Path}'.");

                Task unmounting = share.UnmountAsync(token);
                Message disconnect = await Peer.ReceiveAsync(server, CmdTreeDisconnect, token);
                if (disconnect.Header.TreeId != treeId || disconnect.Header.SessionId != request.Header.SessionId)
                    throw new InvalidOperationException($"Expected TREE_DISCONNECT for '{expectedPath}'.");
                await Peer.RespondAsync(server, disconnect, ClientRequestWire.EncodeEmpty(CmdTreeDisconnect), token);
                await unmounting;
            }

            Task logoff = session.LogoffAsync(token);
            Message requestLogoff = await Peer.ReceiveAsync(server, CmdLogoff, token);
            await Peer.RespondAsync(server, requestLogoff, ClientRequestWire.EncodeEmpty(CmdLogoff), token);
            await logoff;
        }
        finally
        {
            SmbPath.NormalizePaths = previous;
        }
    }
}
