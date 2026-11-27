using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Smb.Authentication;
using Smb.Cryptography;
using Smb.Server;
using Smb.Transport;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.FileSystemInformation;
using static Smb.Wire.WireConstants;

internal sealed class Peer : IAsyncDisposable
{
    private readonly DirectTcpConnection _transport;

    private readonly CancellationTokenSource _timeout;
    private ulong _messageId;

    public ulong SessionId { get; set; }
    public uint TreeId { get; set; }
    public SmbSigner? Signer { get; set; }

    public Peer(DirectTcpConnection transport, TimeSpan? lifetime = null)
    {
        _transport = transport;
        _timeout = new CancellationTokenSource(lifetime ?? TimeSpan.FromSeconds(8));
    }

    public static Task<Peer> ConnectAsync(SmbServer server, TimeSpan? lifetime = null) =>
        ConnectAsync(server.LocalEndPoint ?? throw new InvalidOperationException("Server is unavailable."), lifetime);

    public static async Task<Peer> ConnectAsync(EndPoint endpoint, TimeSpan? lifetime = null)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(endpoint);
            return new Peer(new DirectTcpConnection(socket, DirectTcpRole.Client), lifetime);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    public static async Task<Peer> ConnectGuestAsync(SmbServer server, TimeSpan? lifetime = null)
    {
        var client = await ConnectAsync(server, lifetime);
        try
        {
            await client.NegotiateAsync(DialectSMB302);
            await client.SetupAsync([], StatusSuccess);
            return client;
        }
        catch
        {
            await client.DisposeAsync();
            throw;
        }
    }

    public Task<Reply> NegotiateAsync(params ushort[] dialects) =>
        NegotiateAsync(dialects, 0, default, 0);

    public Task SendMultiProtocolNegotiateAsync(string dialects)
    {
        var offers = Encoding.ASCII.GetBytes(dialects);
        var packet = new byte[35 + offers.Length];
        WriteUInt32LittleEndian(packet, 0x424d53ff);
        packet[4] = 0x72;
        WriteUInt16LittleEndian(packet.AsSpan(33), (ushort)offers.Length);
        offers.CopyTo(packet, 35);
        _messageId++;
        return WritePacketAsync(packet);
    }

    public Task<Reply> NegotiateAsync(ushort[] dialects, ushort securityMode, WireId clientGuid, uint capabilities,
        uint expectedStatus = StatusSuccess) =>
        SendAsync(CmdNegotiate, NegotiateBody(dialects, securityMode, clientGuid, capabilities),
            expectedStatus: expectedStatus);

    public static byte[] NegotiateBody(ushort[] dialects, ushort securityMode, WireId clientGuid, uint capabilities,
        SmbCipherAlgorithm? cipher = null)
    {
        var offersEnd = 36 + 2 * dialects.Length;
        var preauthOffset = (offersEnd + 7) & ~7;
        var cipherOffset = preauthOffset + 16;
        var smb311 = dialects.Contains(DialectSMB311);
        var body = new byte[smb311 ? (cipher is null ? preauthOffset + 14 : cipherOffset + 12) : offersEnd];
        WriteUInt16LittleEndian(body, 36);
        WriteUInt16LittleEndian(body.AsSpan(2), (ushort)dialects.Length);
        WriteUInt16LittleEndian(body.AsSpan(4), securityMode);
        WriteUInt32LittleEndian(body.AsSpan(8), capabilities);
        ((ReadOnlySpan<byte>)clientGuid).CopyTo(body.AsSpan(12));
        for (var index = 0; index < dialects.Length; index++)
            WriteUInt16LittleEndian(body.AsSpan(36 + 2 * index), dialects[index]);
        if (smb311)
        {
            WriteUInt32LittleEndian(body.AsSpan(28), (uint)(HeaderSize + preauthOffset));
            WriteUInt16LittleEndian(body.AsSpan(32), (ushort)(cipher is null ? 1 : 2));
            WriteUInt16LittleEndian(body.AsSpan(preauthOffset), CtxPreauthIntegrity);
            WriteUInt16LittleEndian(body.AsSpan(preauthOffset + 2), 6);
            WriteUInt16LittleEndian(body.AsSpan(preauthOffset + 8), 1);
            WriteUInt16LittleEndian(body.AsSpan(preauthOffset + 12), 1); // SHA-512
            if (cipher is { } algorithm)
            {
                WriteUInt16LittleEndian(body.AsSpan(cipherOffset), CtxEncryption);
                WriteUInt16LittleEndian(body.AsSpan(cipherOffset + 2), 4);
                WriteUInt16LittleEndian(body.AsSpan(cipherOffset + 8), 1);
                WriteUInt16LittleEndian(body.AsSpan(cipherOffset + 10), (ushort)algorithm);
            }
        }
        return body;
    }

    public async Task<Reply> SetupAsync(byte[] token, uint expectedStatus, byte securityMode = 0)
    {
        var reply = await SendAsync(CmdSessionSetup, SetupBody(token, securityMode), signed: false, expectedStatus: expectedStatus);
        SessionId = reply.Header.SessionId;
        return reply;
    }

    public static byte[] SetupBody(ReadOnlySpan<byte> token, byte securityMode = 0)
    {
        var body = new byte[24 + token.Length];
        WriteUInt16LittleEndian(body, 25);
        body[3] = securityMode;
        WriteUInt16LittleEndian(body.AsSpan(12), HeaderSize + 24);
        WriteUInt16LittleEndian(body.AsSpan(14), (ushort)token.Length);
        token.CopyTo(body.AsSpan(24));
        return body;
    }

    public async Task AuthenticateNtlmAsync(string user, string password, string domain, byte securityMode = 0)
    {
        using var ntlm = new NtlmInitiator(user, password, domain);
        var spnego = new SpnegoInitiator(ntlm);
        var challenge = await SetupAsync(spnego.Negotiate(), StatusMoreProcessingRequired, securityMode);
        var completed = await SetupAsync(spnego.Authenticate(challenge.Body[8..]), StatusSuccess, securityMode);
        spnego.Complete(completed.Body[8..]);
        Signer = new SmbSigner(SmbKeyDerivation.DeriveSigningKey(spnego.SessionKey!));
        if (SessionId == 0 || (completed.Header.Flags & FlagSigned) == 0 || !Signer.Verify(completed.Packet))
            throw new InvalidDataException("Expected a signed NTLMv2 session setup response.");
    }

    public static byte[] TreeConnectBody(string share)
    {
        var path = Utf16ToBytes($@"\\server\{share}");
        var body = new byte[8 + path.Length];
        WriteUInt16LittleEndian(body, 9);
        WriteUInt16LittleEndian(body.AsSpan(4), HeaderSize + 8);
        WriteUInt16LittleEndian(body.AsSpan(6), (ushort)path.Length);
        path.CopyTo(body, 8);
        return body;
    }

    public async Task<Reply> TreeConnectAsync(string share, uint expectedStatus = StatusSuccess)
    {
        var reply = await SendAsync(CmdTreeConnect, TreeConnectBody(share), expectedStatus: expectedStatus);
        TreeId = reply.Header.TreeId;
        return reply;
    }

    public static byte[] CreateBody(string path, uint disposition, uint options = 0, byte requestedOplock = 0)
    {
        var name = Utf16ToBytes(path);
        var body = new byte[Math.Max(57, 56 + name.Length)];
        WriteUInt16LittleEndian(body, 57);
        body[3] = requestedOplock;
        WriteUInt32LittleEndian(body.AsSpan(36), disposition);
        WriteUInt32LittleEndian(body.AsSpan(40), options);
        WriteUInt16LittleEndian(body.AsSpan(44), HeaderSize + 56);
        WriteUInt16LittleEndian(body.AsSpan(46), (ushort)name.Length);
        name.CopyTo(body, 56);
        return body;
    }

    public Task<Reply> CreateAsync(string path, uint disposition, uint options = 0, byte requestedOplock = 0) =>
        SendAsync(CmdCreate, CreateBody(path, disposition, options, requestedOplock));

    public static byte[] SharedFileCreateBody(string path, uint disposition, byte requestedOplock)
    {
        var body = CreateBody(path, disposition, requestedOplock: requestedOplock);
        WriteUInt32LittleEndian(body.AsSpan(24), 3); // FILE_READ_DATA | FILE_WRITE_DATA
        WriteUInt32LittleEndian(body.AsSpan(32), 3); // FILE_SHARE_READ | FILE_SHARE_WRITE
        return body;
    }

    public static byte[] ReadBody(WireId fileId, uint length, ulong offset = 0)
    {
        var body = new byte[49];
        WriteUInt16LittleEndian(body, 49);
        WriteUInt32LittleEndian(body.AsSpan(4), length);
        WriteUInt64LittleEndian(body.AsSpan(8), offset);
        ((ReadOnlySpan<byte>)fileId).CopyTo(body.AsSpan(16));
        return body;
    }

    public Task<Reply> ReadAsync(WireId fileId, uint length, ulong offset = 0, uint expectedStatus = StatusSuccess) =>
        SendAsync(CmdRead, ReadBody(fileId, length, offset), expectedStatus: expectedStatus);

    public static byte[] WriteBody(WireId fileId, byte[] data, ulong offset = 0)
    {
        var body = new byte[48 + data.Length];
        WriteUInt16LittleEndian(body, 49);
        WriteUInt16LittleEndian(body.AsSpan(2), HeaderSize + 48);
        WriteUInt32LittleEndian(body.AsSpan(4), (uint)data.Length);
        WriteUInt64LittleEndian(body.AsSpan(8), offset);
        ((ReadOnlySpan<byte>)fileId).CopyTo(body.AsSpan(16));
        data.CopyTo(body, 48);
        return body;
    }

    public Task<Reply> WriteAsync(WireId fileId, byte[] data, ulong offset = 0) =>
        SendAsync(CmdWrite, WriteBody(fileId, data, offset));

    public static byte[] CloseBody(WireId fileId)
    {
        var body = new byte[24];
        WriteUInt16LittleEndian(body, 24);
        ((ReadOnlySpan<byte>)fileId).CopyTo(body.AsSpan(8));
        return body;
    }

    public Task<Reply> CloseAsync(WireId fileId, uint expectedStatus = StatusSuccess) =>
        SendAsync(CmdClose, CloseBody(fileId), expectedStatus: expectedStatus);

    public static byte[] OplockAcknowledgmentBody(WireId fileId)
    {
        var body = new byte[24];
        WriteUInt16LittleEndian(body, 24);
        ((ReadOnlySpan<byte>)fileId).CopyTo(body.AsSpan(8));
        return body;
    }

    public Task<Reply> FlushAsync(WireId fileId, uint expectedStatus = StatusSuccess) =>
        SendAsync(CmdFlush, CloseBody(fileId), expectedStatus: expectedStatus);

    public Task<Reply> DirectoryAsync(WireId fileId, string pattern, uint expectedStatus = StatusSuccess, byte flags = 0,
        uint outputLength = 4096, byte infoClass = FileDirectoryInformation, bool omitEmptyBuffer = false) =>
        SendAsync(CmdQueryDirectory, DirectoryBody(fileId, pattern, flags, outputLength, infoClass, omitEmptyBuffer),
            expectedStatus: expectedStatus);

    public static byte[] DirectoryBody(WireId fileId, string pattern, byte flags, uint outputLength,
        byte infoClass, bool omitEmptyBuffer = false)
    {
        var name = Utf16ToBytes(pattern);
        var body = new byte[32 + (omitEmptyBuffer ? name.Length : Math.Max(1, name.Length))];
        WriteUInt16LittleEndian(body, 33);
        body[2] = infoClass;
        body[3] = flags;
        ((ReadOnlySpan<byte>)fileId).CopyTo(body.AsSpan(8));
        if (name.Length > 0)
        {
            WriteUInt16LittleEndian(body.AsSpan(24), HeaderSize + 32);
            WriteUInt16LittleEndian(body.AsSpan(26), (ushort)name.Length);
            name.CopyTo(body, 32);
        }
        WriteUInt32LittleEndian(body.AsSpan(28), outputLength);
        return body;
    }

    public Task<Reply> QueryInfoAsync(WireId fileId, byte infoType, byte infoClass, uint outputLength,
        uint expectedStatus = StatusSuccess, byte[]? input = null)
    {
        var body = new byte[40 + Math.Max(1, input?.Length ?? 0)];
        WriteUInt16LittleEndian(body, 41);
        body[2] = infoType;
        body[3] = infoClass;
        WriteUInt32LittleEndian(body.AsSpan(4), outputLength);
        if (input is { Length: > 0 })
        {
            WriteUInt16LittleEndian(body.AsSpan(8), HeaderSize + 40);
            WriteUInt32LittleEndian(body.AsSpan(12), (uint)input.Length);
            input.CopyTo(body, 40);
        }
        ((ReadOnlySpan<byte>)fileId).CopyTo(body.AsSpan(24));
        return SendAsync(CmdQueryInfo, body, expectedStatus: expectedStatus);
    }

    public Task<Reply> SetInfoAsync(WireId fileId, byte infoClass, byte[] data, byte infoType = InfoFile,
        uint expectedStatus = StatusSuccess)
    {
        var body = new byte[32 + data.Length];
        WriteUInt16LittleEndian(body, 33);
        body[2] = infoType;
        body[3] = infoClass;
        WriteUInt32LittleEndian(body.AsSpan(4), (uint)data.Length);
        WriteUInt16LittleEndian(body.AsSpan(8), HeaderSize + 32);
        ((ReadOnlySpan<byte>)fileId).CopyTo(body.AsSpan(16));
        data.CopyTo(body, 32);
        return SendAsync(CmdSetInfo, body, expectedStatus: expectedStatus);
    }

    public Task<Reply> LockAsync(WireId fileId, uint flags, uint expectedStatus = StatusSuccess, ulong offset = 0, ulong length = 100) =>
        LockAsync(fileId, expectedStatus, (offset, length, flags));

    public Task<Reply> LockAsync(WireId fileId, uint expectedStatus, params (ulong Offset, ulong Length, uint Flags)[] ranges)
    {
        var body = new byte[24 + 24 * ranges.Length];
        WriteUInt16LittleEndian(body, 48);
        WriteUInt16LittleEndian(body.AsSpan(2), (ushort)ranges.Length);
        ((ReadOnlySpan<byte>)fileId).CopyTo(body.AsSpan(8));
        for (var i = 0; i < ranges.Length; i++)
        {
            var element = body.AsSpan(24 + 24 * i);
            WriteUInt64LittleEndian(element, ranges[i].Offset);
            WriteUInt64LittleEndian(element[8..], ranges[i].Length);
            WriteUInt32LittleEndian(element[16..], ranges[i].Flags);
        }
        return SendAsync(CmdLock, body, expectedStatus: expectedStatus);
    }

    public Task<Reply> NotifyAsync(WireId fileId, ChangeNotifyFilter filter = ChangeNotifyFilter.FileName,
        uint maximumLength = 4096, bool signed = true, ushort creditCharge = 1)
    {
        var body = new byte[32];
        WriteUInt16LittleEndian(body, 32);
        WriteUInt32LittleEndian(body.AsSpan(4), maximumLength);
        ((ReadOnlySpan<byte>)fileId).CopyTo(body.AsSpan(8));
        WriteUInt32LittleEndian(body.AsSpan(24), (uint)filter);
        return SendAsync(CmdChangeNotify, body, signed, StatusPending, creditCharge);
    }

    public Task CancelAsync(Header request, bool asynchronous = true)
    {
        var command = Build(CmdCancel, [4, 0, 0, 0], asynchronous ? FlagAsyncCommand : 0, request.MessageId);
        WriteUInt16LittleEndian(command.AsSpan(14), 0);
        if (asynchronous)
            WriteUInt64LittleEndian(command.AsSpan(32), request.AsyncId);
        if (Signer is not null)
            Signer.SignClient(command);
        return WritePacketAsync(command);
    }

    public Task<Reply> IoctlAsync(uint code, WireId fileId = default, byte[]? data = null,
        uint expectedStatus = StatusSuccess, uint maximumOutput = 4096)
    {
        data ??= [];
        var body = new byte[Math.Max(57, 56 + data.Length)];
        WriteUInt16LittleEndian(body, 57);
        WriteUInt32LittleEndian(body.AsSpan(4), code);
        ((ReadOnlySpan<byte>)fileId).CopyTo(body.AsSpan(8));
        if (data.Length > 0)
        {
            WriteUInt32LittleEndian(body.AsSpan(24), HeaderSize + 56);
            WriteUInt32LittleEndian(body.AsSpan(28), (uint)data.Length);
            data.CopyTo(body, 56);
        }
        WriteUInt32LittleEndian(body.AsSpan(44), maximumOutput);
        WriteUInt32LittleEndian(body.AsSpan(48), 1);
        return SendAsync(CmdIoctl, body, expectedStatus: expectedStatus);
    }

    public static byte[] Compound(byte[] first, byte[] second)
    {
        var aligned = (first.Length + 7) & ~7;
        WriteUInt32LittleEndian(first.AsSpan(20), (uint)aligned);
        var packet = new byte[aligned + second.Length];
        first.CopyTo(packet, 0);
        second.CopyTo(packet, aligned);
        return packet;
    }

    public byte[] Build(ushort command, ReadOnlySpan<byte> body, uint flags = 0, ulong? requestId = null, ushort creditCharge = 0)
    {
        var header = Header.Create(command);
        header.Flags = flags;
        header.MessageId = requestId ?? _messageId++;
        header.SessionId = SessionId;
        header.TreeId = TreeId;
        header.Credit = 1;
        header.CreditCharge = creditCharge;
        var packet = new byte[HeaderSize + body.Length];
        header.EncodeAt(packet);
        body.CopyTo(packet.AsSpan(HeaderSize));
        return packet;
    }

    public async Task<Reply> SendAsync(ushort command, byte[] body, bool signed = true,
        uint expectedStatus = StatusSuccess, ushort creditCharge = 0)
    {
        var packet = Build(command, body, creditCharge: creditCharge);
        if (signed && Signer is not null)
            Signer.SignClient(packet);
        await WritePacketAsync(packet);
        var reply = await ReceiveExpectedAsync(command, expectedStatus);
        if (reply.Header.MessageId != ReadUInt64LittleEndian(packet.AsSpan(24)))
            throw new InvalidDataException($"Unexpected message ID {reply.Header.MessageId} in the SMB response.");
        return reply;
    }

    public async Task WritePacketAsync(byte[] packet)
    {
        await _transport.WriteMessageAsync(packet, _timeout.Token);
    }

    public async Task<byte[]> ReceivePacketAsync()
    {
        using var frame = await _transport.ReadMessageAsync(_timeout.Token)
            ?? throw new EndOfStreamException("The server closed the connection.");
        return frame.Payload.ToArray();
    }

    public async Task<Reply> ReceiveAsync()
    {
        var packet = await ReceivePacketAsync();
        var header = new Header();
        header.Parse(packet);
        if (!header.IsResponse)
            throw new InvalidDataException("Expected a response from the server.");
        return new Reply(header, packet);
    }

    public async ValueTask DisposeAsync()
    {
        Signer?.Dispose();
        await _transport.DisposeAsync();
        _timeout.Dispose();
    }

    private async Task<Reply> ReceiveExpectedAsync(ushort command, uint expectedStatus)
    {
        var reply = await ReceiveAsync();
        if (reply.Header.Command != command || reply.Header.Status != expectedStatus)
            throw new InvalidDataException($"SMB command 0x{reply.Header.Command:X4} returned {reply.Header.Status:X8}. " +
                $"Expected command 0x{command:X4} and status {expectedStatus:X8}.");
        return reply;
    }

    public sealed record Reply
    {
        public Header Header { get; init; }
        public byte[] Packet { get; init; }

        public ReadOnlySpan<byte> Body => Packet.AsSpan(HeaderSize);

        public Reply(Header Header, byte[] Packet)
        {
            this.Header = Header;
            this.Packet = Packet;
        }

        public void Deconstruct(out Header Header, out byte[] Packet)
        {
            Header = this.Header;
            Packet = this.Packet;
        }
    }
}
