using System.Net;
using System.Security.Cryptography;
using Smb.Cryptography;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.WireConstants;

internal static class SessionProtection
{
    public static async Task RunAsync()
    {
        byte[] key = "0123456789abcdef"u8.ToArray();
        using var fixture = new Scratch();
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", new LocalBackend(fixture.Path))],
            MaximumDialect = DialectSMB311,
            RequireEncryption = true,
            Authentication = () => new TwoStepAuthentication(key)
        });
        Task serving = server.ListenAndServeAsync();
        try
        {
            await using var noCipher = await Peer.ConnectAsync(server);
            await noCipher.NegotiateAsync([DialectSMB311], SigningEnabled, default, CapEncryption, StatusNotSupported);
            await VerifyCipherAsync(server, key, SmbCipherAlgorithm.Aes128Ccm);
            if (AesGcm.IsSupported)
                await VerifyCipherAsync(server, key, SmbCipherAlgorithm.Aes128Gcm);
        }
        finally
        {
            await server.DisposeAsync();
            await serving;
        }
    }

    private static async Task VerifyCipherAsync(SmbServer server, byte[] key, SmbCipherAlgorithm cipher)
    {
        await using var peer = await Peer.ConnectAsync(server);
        byte[] negotiateHash = SmbPreauthentication.CreateClientHash();
        var offer = Peer.NegotiateBody([DialectSMB311], SigningRequired, default, 0, cipher);
        var negotiated = await ExchangeAsync(peer, CmdNegotiate, offer, negotiateHash, StatusSuccess);
        Check(ReadUInt16LittleEndian(negotiated.Body[4..]) == DialectSMB311 &&
            (ReadUInt32LittleEndian(negotiated.Body[24..]) & CapEncryption) == 0 &&
            ReadUInt16LittleEndian(negotiated.Body[6..]) == 2);
        int offset = (int)ReadUInt32LittleEndian(negotiated.Body[60..]);
        var preauth = negotiated.Packet.AsSpan(offset);
        Check(ReadUInt16LittleEndian(preauth) == CtxPreauthIntegrity);
        var cipherContext = preauth[((8 + ReadUInt16LittleEndian(preauth[2..]) + 7) & ~7)..];
        Check(ReadUInt16LittleEndian(cipherContext) == CtxEncryption &&
            ReadUInt16LittleEndian(cipherContext[10..]) == (ushort)cipher);

        // Interleave two handshakes on one TCP connection before completing either session.
        byte[] firstHash = negotiateHash.ToArray();
        byte[] secondHash = negotiateHash.ToArray();
        var challenge = Peer.SetupBody([1]);
        var first = await ExchangeAsync(peer, CmdSessionSetup, challenge, firstHash, StatusMoreProcessingRequired);
        var second = await ExchangeAsync(peer, CmdSessionSetup, challenge, secondHash, StatusMoreProcessingRequired);
        Check(first.Header.SessionId != second.Header.SessionId);
        var authenticate = Peer.SetupBody([3]);
        foreach (var (id, hash) in new[] { (first.Header.SessionId, firstHash), (second.Header.SessionId, secondHash) })
        {
            peer.SessionId = id;
            var final = await ExchangeAsync(peer, CmdSessionSetup, authenticate, hash, StatusSuccess, hashReply: false);
            using var signer = new SmbSigner(SmbKeyDerivation.DeriveSmb311SigningKey(key, hash));
            Check((final.Header.Flags & FlagSigned) != 0 && signer.Verify(final.Packet));
            Check(ReadUInt16LittleEndian(final.Body[2..]) == SessionFlagEncryptData);
        }

        peer.SessionId = first.Header.SessionId;
        using var encrypt = new SmbTransformCipher(SmbKeyDerivation.DeriveSmb311ClientEncryptionKey(key, firstHash), cipher);
        using var decrypt = new SmbTransformCipher(SmbKeyDerivation.DeriveSmb311ClientDecryptionKey(key, firstHash), cipher);
        await ExchangeProtectedAsync(CmdEcho, [4, 0, 0, 0]);
        var tree = await ExchangeProtectedAsync(CmdTreeConnect, Peer.TreeConnectBody("share"));
        peer.TreeId = tree.Header.TreeId;
        const byte levelII = 0x01;
        const byte exclusive = 0x08;
        var opened = await ExchangeProtectedAsync(CmdCreate,
            Peer.SharedFileCreateBody("encrypted.txt", FileOverwriteIf, levelII));
        Check(opened.Body[2] == 0);
        var ownerId = new WireId(opened.Body[64..80]);
        var secondOpen = await ExchangeProtectedAsync(CmdCreate,
            Peer.SharedFileCreateBody("encrypted.txt", FileOpen, exclusive));
        Check(secondOpen.Body[2] == 0);
        var secondId = new WireId(secondOpen.Body[64..80]);
        Check(ownerId != secondId);
        var ack = Peer.OplockAcknowledgmentBody(ownerId);
        await ExchangeProtectedAsync(CmdOplockBreak, ack, StatusInvalidDeviceState);
        await ExchangeProtectedAsync(CmdWrite, Peer.WriteBody(ownerId, "uncached"u8.ToArray()));
        Check((await ExchangeProtectedAsync(CmdRead, Peer.ReadBody(secondId, 8))).Body[16..].SequenceEqual("uncached"u8));
        await ExchangeProtectedAsync(CmdClose, Peer.CloseBody(ownerId));
        await ExchangeProtectedAsync(CmdOplockBreak, ack, StatusFileClosed);
        await ExchangeProtectedAsync(CmdClose, Peer.CloseBody(secondId));

        byte[] corrupt = encrypt.Seal(peer.Build(CmdEcho, [4, 0, 0, 0]), peer.SessionId);
        corrupt[4] ^= 1; // Authentication tag.
        await peer.WritePacketAsync(corrupt);
        try
        {
            await peer.ReceivePacketAsync();
            throw new InvalidDataException("Received an SMB reply to an unauthenticated transform.");
        }
        catch (EndOfStreamException)
        {
        }

        async Task<Peer.Reply> ExchangeProtectedAsync(ushort command, byte[] body, uint status = StatusSuccess)
        {
            byte[] request = peer.Build(command, body);
            await peer.WritePacketAsync(encrypt.Seal(request, peer.SessionId));
            byte[] response = decrypt.Open(await peer.ReceivePacketAsync()).ToArray();
            var header = new Header();
            header.Parse(response);
            Check(header.IsResponse && header.Command == command && header.Status == status &&
                header.SessionId == peer.SessionId && header.MessageId == ReadUInt64LittleEndian(request.AsSpan(24)));
            return new Peer.Reply(header, response);
        }
    }

    private static async Task<Peer.Reply> ExchangeAsync(Peer peer, ushort command, byte[] body, byte[] hash, uint status,
        bool hashReply = true)
    {
        byte[] request = peer.Build(command, body);
        SmbPreauthentication.Update(hash, request);
        await peer.WritePacketAsync(request);
        var reply = await peer.ReceiveAsync();
        Check(reply.Header.Command == command && reply.Header.Status == status);
        if (hashReply)
            SmbPreauthentication.Update(hash, reply.Packet);
        return reply;
    }

    private static void Check(bool condition)
    {
        if (!condition)
            throw new InvalidDataException("Unexpected SMB 3.1.1 negotiation or session protection.");
    }
}
