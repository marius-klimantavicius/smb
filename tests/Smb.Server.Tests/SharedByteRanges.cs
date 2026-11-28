using System.Net;
using System.Net.Sockets;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Transport;
using Smb.Wire;
using static Smb.Wire.WireConstants;

internal static class SharedByteRanges
{
    private const uint Exclusive = LockFlagExclusiveLock | LockFlagFailImmediately;
    private const uint Shared = LockFlagSharedLock | LockFlagFailImmediately;
    private const uint Unlock = LockFlagUnlock;

    public static async Task RunAsync()
    {
        using var scratch = new Scratch();
        File.WriteAllBytes(Path.Combine(scratch.Path, "ranges.txt"), "abcdefghijklmnop"u8.ToArray());
        File.WriteAllBytes(Path.Combine(scratch.Path, "independent.txt"), "other"u8.ToArray());

        var accounts = new MemoryCredentials();
        accounts.Add("TEST", "alice", "secret");
        accounts.Add("TEST", "bob", "secret");

        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", new LocalBackend(scratch.Path))],
            Authentication = NtlmServer.CreateFactory(accounts, "SRV"),
            RequireSigning = true,
        });
        _ = server.ListenAndServeAsync();

        using var ownerSocket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        await ownerSocket.ConnectAsync(server.LocalEndPoint!);

        await using var owner = new Peer(new DirectTcpConnection(ownerSocket, DirectTcpRole.Client));
        await using var contender = await Peer.ConnectAsync(server);
        await SignInAsync(owner, "alice");
        await SignInAsync(contender, "bob");

        var ownerId = await OpenAsync(owner, "ranges.txt");
        var contenderId = await OpenAsync(contender, "ranges.txt");
        Verify(owner, await owner.LockAsync(ownerId, StatusSuccess, (0, 4, Exclusive), (4, 4, Exclusive)));
        Verify(contender, await contender.LockAsync(contenderId, Exclusive, StatusLockNotGranted, length: 4));
        Verify(contender, await contender.ReadAsync(contenderId, 4, expectedStatus: StatusLockConflict));
        Verify(contender, await contender.SendAsync(CmdWrite, Peer.WriteBody(contenderId, [0]), expectedStatus: StatusLockConflict));
        Verify(contender, await contender.LockAsync(ownerId, Unlock, StatusInvalidHandle, length: 4));
        Verify(contender, await contender.LockAsync(contenderId, Unlock, StatusRangeNotLocked, length: 4));
        Verify(contender, await contender.CloseAsync(ownerId, StatusInvalidHandle));
        Check(Verify(owner, await owner.ReadAsync(ownerId, 4)).Body[16..].SequenceEqual("abcd"u8));

        var independent = await OpenAsync(contender, "independent.txt");
        Verify(contender, await contender.LockAsync(independent, Exclusive, length: 4));
        Verify(contender, await contender.WriteAsync(independent, "free"u8.ToArray()));
        Check(Verify(contender, await contender.ReadAsync(independent, 5)).Body[16..].SequenceEqual("freer"u8));
        Verify(contender, await contender.CloseAsync(independent));
        Verify(contender, await contender.WriteAsync(contenderId, "IO"u8.ToArray(), offset: 14));

        var firstTree = owner.TreeId;
        Verify(owner, await owner.TreeConnectAsync("share"));

        var otherTreeId = await OpenAsync(owner, "./ranges.txt");
        Verify(owner, await owner.LockAsync(otherTreeId, Exclusive, StatusLockNotGranted, length: 4));
        Verify(owner, await owner.LockAsync(otherTreeId, Exclusive, offset: 8, length: 4));

        var secondTree = owner.TreeId;
        owner.TreeId = firstTree;
        Verify(owner, await owner.LockAsync(ownerId, StatusRangeNotLocked, (0, 4, Unlock), (8, 4, Unlock), (4, 4, Unlock)));
        Verify(contender, await contender.LockAsync(contenderId, Shared, length: 4));
        Check(Verify(contender, await contender.ReadAsync(contenderId, 4)).Body[16..].SequenceEqual("abcd"u8));
        Verify(contender, await contender.LockAsync(contenderId, Exclusive, StatusLockNotGranted, offset: 4, length: 4));
        Verify(contender, await contender.LockAsync(contenderId, Exclusive, StatusLockNotGranted, offset: 8, length: 4));
        Verify(contender, await contender.LockAsync(contenderId, StatusLockNotGranted, (12, 2, Exclusive), (4, 4, Exclusive)));
        Verify(owner, await owner.LockAsync(ownerId, Exclusive, offset: 12, length: 2));
        Verify(owner, await owner.CloseAsync(ownerId));
        Verify(contender, await contender.LockAsync(contenderId, Exclusive, offset: 4, length: 4));
        Verify(contender, await contender.LockAsync(contenderId, Exclusive, offset: 12, length: 2));

        owner.TreeId = secondTree;
        Verify(owner, await owner.SendAsync(CmdTreeDisconnect, [4, 0, 0, 0]));
        Verify(contender, await contender.LockAsync(contenderId, Exclusive, offset: 8, length: 4));
        Verify(contender, await contender.LockAsync(contenderId, Unlock, offset: 8, length: 4));
        Verify(owner, await owner.TreeConnectAsync("share"));

        var disconnectOwner = await OpenAsync(owner, "ranges.txt");
        Verify(owner, await owner.LockAsync(disconnectOwner, Exclusive, offset: 8, length: 4));
        Verify(owner, await owner.LockAsync(disconnectOwner, Exclusive, StatusLockNotGranted, offset: 4, length: 4));
        Verify(contender, await contender.LockAsync(contenderId, Exclusive, StatusLockNotGranted, offset: 8, length: 4));

        // EOF from the server follows connection cleanup and provides a teardown barrier.
        ownerSocket.Shutdown(SocketShutdown.Send);
        try
        {
            await owner.ReceivePacketAsync();
            throw new InvalidDataException("Expected the server to close the connection.");
        }
        catch (EndOfStreamException)
        {
        }

        Verify(contender, await contender.LockAsync(contenderId, Exclusive, offset: 8, length: 4));
        Verify(contender, await contender.CloseAsync(contenderId));
    }

    private static async Task SignInAsync(Peer peer, string user)
    {
        const ushort securityMode = SigningEnabled | SigningRequired;
        await peer.NegotiateAsync([DialectSMB302], securityMode, default, CapLargeMTU);
        await peer.AuthenticateNtlmAsync(user, "secret", "TEST", (byte)securityMode);
        Verify(peer, await peer.TreeConnectAsync("share"));
    }

    private static async Task<WireId> OpenAsync(Peer peer, string path) => new WireId(Verify(peer, await peer.SendAsync(CmdCreate, Peer.SharedFileCreateBody(path, FileOpen, requestedOplock: 0))).Body[64..80]);

    private static Peer.Reply Verify(Peer peer, Peer.Reply reply)
    {
        Check(reply.Header.SessionId == peer.SessionId && (reply.Header.Flags & FlagSigned) != 0 && peer.Signer!.Verify(reply.Packet));
        return reply;
    }

    private static void Check(bool result, [System.Runtime.CompilerServices.CallerArgumentExpression(nameof(result))] string? expression = null)
    {
        if (!result)
            throw new InvalidDataException($"Byte-range workflow check failed: {expression}");
    }
}
