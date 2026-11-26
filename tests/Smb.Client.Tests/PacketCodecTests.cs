using System.Buffers;
using System.Globalization;
using System.Reflection;
using System.Text;
using Smb.Client;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static class PacketCodecTests
{
    private static readonly WireId FileId = new([9, 8, 7, 6, 0, 0, 0, 0, 5, 4, 3, 2, 0, 0, 0, 0]);
    private static readonly WireId Guid = new([1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
    private static readonly ClientFiletime Time = ClientFiletime.FromNanoseconds(-1234567800);
    private static readonly byte[] Token = [1, 2, 3];
    private static readonly ReadOnlyMemory<byte>[] CreateContexts =
        [new byte[] { 0, 0, 0, 0, 11 }, new byte[] { 0, 0, 0, 0, 22, 33 }];

    private static readonly Dictionary<string, string> Vectors = File.ReadLines(Path.Combine(
        AppContext.BaseDirectory, "Reference", "client-packets.tsv"))
        .Select(line => line.Split('\t', 2))
        .ToDictionary(static pair => pair[0], static pair => pair[1], StringComparer.Ordinal);

    internal static void Run()
    {
        TestConstants();
        TestNegotiate();
        TestRequests();
        TestRequestHeader();
        TestResponses();
        TestCreateBuffers();
        TestErrors();
        TestMetadata();
        TestCopy();
    }

    private static void TestConstants()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "Reference", "client-constants.tsv");
        FieldInfo[] constants = typeof(ClientWireConstants).GetFields(BindingFlags.Static | BindingFlags.NonPublic);
        var byName = constants.ToDictionary(static field => field.Name, StringComparer.Ordinal);

        int count = 0;
        foreach (string row in File.ReadLines(path))
        {
            string[] fields = row.Split('\t');
            object? value = byName[fields[0]].GetRawConstantValue();
            string hex = value is string bytes
                ? Convert.ToHexString(Encoding.Latin1.GetBytes(bytes)).ToLowerInvariant()
                : ((ulong)value!).ToString("x", CultureInfo.InvariantCulture);
            Equal(fields[2], hex, fields[0]);
            count++;
        }

        Equal(byName.Count, count, "client wire constant count");
    }

    private static void TestNegotiate()
    {
        byte[] hash = ClientNegotiateWire.EncodeHashContext([1], [2, 3, 4]);
        byte[] cipher = ClientNegotiateWire.EncodeCipherContext([2, 1]);
        Match("hash", hash);
        Match("cipher", cipher);

        MatchPacket("negotiate-request", CmdNegotiate,
            ClientNegotiateWire.EncodeRequest(2, 0x44, Guid, [DialectSMB311, DialectSMB302], [hash, cipher]));
        ClientNegotiateRequest request = ClientNegotiateWire.DecodeRequest(Body("negotiate-request"));
        Equal((ushort)2, request.SecurityMode, "request security mode");
        Equal(0x44U, request.Capabilities, "request capabilities");
        Equal(Guid, request.ClientGuid, "request GUID");
        Equal(104U, request.ContextOffset, "request contexts offset");
        Equal((ushort)2, request.ContextCount, "request contexts count");
        Equal(10, request.Contexts.Length, "pinned request context view uses the fixed-body offset");
        Equal(DialectSMB311, request.Dialects[0], "requested first dialect");
        Equal(DialectSMB302, request.Dialects[1], "requested second dialect");

        var responseFields = new ClientNegotiateResponse(2, DialectSMB311, 0, Guid, 0x44, 4096, 8192, 16384,
            Time, default, 0, 0, 0, Token, default);
        MatchPacket("negotiate-response", CmdNegotiate,
            ClientResponseWire.EncodeNegotiate(responseFields, [hash, cipher]));
        ClientNegotiateResponse response = ClientResponseWire.DecodeNegotiate(Body("negotiate-response"));
        Equal(Time, response.SystemTime, "response clock");
        Equal(default(ClientFiletime), response.ServerStartTime, "response start time");
        Equal(8192U, response.MaxReadSize, "response max read");
        Equal(Guid, response.ServerGuid, "response GUID");
        Equal((ushort)2, response.ContextCount, "response contexts count");
        if (!response.SecurityBuffer.Span.SequenceEqual(Token))
            throw new InvalidOperationException("Incorrect negotiation security buffer.");

        ClientNegotiateContext hashContext = ClientNegotiateWire.DecodeContext(response.Contexts);
        Equal(CtxPreauthIntegrity, hashContext.Type, "hash type");
        Equal(24, hashContext.Next, "hash context next offset");
        ClientHashContext parameters = ClientNegotiateWire.DecodeHashContext(hashContext.Data);
        Equal((ushort)1, parameters.Algorithms.Single(), "hash algorithm");
        Equal("020304", Convert.ToHexString(parameters.Salt.Span), "hash salt");
        ClientNegotiateContext cipherContext = ClientNegotiateWire.DecodeContext(response.Contexts[hashContext.Next..]);
        Equal(CtxEncryption, cipherContext.Type, "cipher type");
        ushort[] choices = ClientNegotiateWire.DecodeCipherContext(cipherContext.Data.Span);
        if (!choices.SequenceEqual(new ushort[] { 2, 1 }))
            throw new InvalidOperationException("Incorrect encryption context cipher order.");
    }

    private static void TestRequests()
    {
        const ulong session = 0x1020304050607080;
        const uint flag = 0x99887766;
        MatchPacket("session-request", CmdSessionSetup,
            ClientRequestWire.EncodeSessionSetup(3, 2, 7, 0x11223344, session, Token));
        ClientSessionSetupRequest setup = ClientRequestWire.DecodeSessionSetup(Body("session-request"));
        Equal((byte)3, setup.Flags, "session request flags");
        Equal((byte)2, setup.SecurityMode, "session request security mode");
        Equal(0x11223344U, setup.Channel, "session request channel");
        Equal(session, setup.PreviousSessionId, "session request predecessor");

        MatchPacket("tree-request", CmdTreeConnect, ClientRequestWire.EncodeTreeConnect(3, @"\\server\şhare"));
        var create = new ClientCreateRequest(7, 8, 3, 123, 22, 33, 44, 55, 66, 0, 0, 0, 0, "Å", default);
        MatchPacket("create-request", CmdCreate, ClientRequestWire.EncodeCreate(create, CreateContexts));
        ReadOnlyMemory<byte> createBody = Body("create-request");
        ExpectInvalid(() => ClientRequestWire.DecodeCreate(createBody));
        var paddedCreate = new byte[createBody.Length + 6];
        createBody.CopyTo(paddedCreate);
        ClientCreateRequest opened = ClientRequestWire.DecodeCreate(paddedCreate);
        Equal(create with
        {
            NameOffset = 120,
            NameLength = 2,
            CreateContextsOffset = 128,
            CreateContextsLength = 20,
            Contexts = opened.Contexts
        }, opened, "decoded create request");
        Equal(5U, U32(opened.Contexts.Span), "create request padded context next field");

        MatchPacket("close-request", CmdClose, ClientRequestWire.EncodeClose(12, FileId));
        MatchPacket("flush-request", CmdFlush, ClientRequestWire.EncodeFlush(FileId));
        Equal(FileId, ClientRequestWire.DecodeFlush(Body("flush-request").Span), "flush file ID");
        MatchPacket("logoff-request", CmdLogoff, ClientRequestWire.EncodeEmpty(CmdLogoff));
        MatchPacket("disconnect-request", CmdTreeDisconnect, ClientRequestWire.EncodeEmpty(CmdTreeDisconnect));
        ClientRequestWire.DecodeEmpty(CmdLogoff, Body("logoff-request").Span);
        ClientRequestWire.DecodeEmpty(CmdTreeDisconnect, Body("disconnect-request").Span);

        byte[] cancel = ClientRequestWire.EncodeEmpty(CmdCancel);
        new ClientRequestHeader(CmdCancel, Flags: FlagAsyncCommand, MessageId: flag, AsyncId: session, SessionId: 7)
            .EncodeAt(cancel);
        Match("cancel-request", cancel);
        ClientRequestWire.DecodeEmpty(CmdCancel, Body("cancel-request").Span);
        var header = new Header();
        header.Parse(Vector("cancel-request"));
        Equal(session, header.AsyncId, "cancel async ID");
        Equal((ulong)flag, header.MessageId, "cancel message ID");

        var read = new ClientReadRequest(0xA1, 2, 5, 6, FileId, 3, 4, 5, 0, 0);
        MatchPacket("read-request", CmdRead, ClientRequestWire.EncodeRead(read, default));
        MatchPacket("read-with-channel-request", CmdRead, ClientRequestWire.EncodeRead(read, [0xEF, 0x12]));
        Equal(read, ClientRequestWire.DecodeRead(Body("read-request").Span), "decoded read request");
        ExpectInvalid(() => ClientRequestWire.DecodeRead(Body("read-with-channel-request").Span));
        byte[] padded = new byte[Body("read-with-channel-request").Length + HeaderSize];
        Body("read-with-channel-request").CopyTo(padded);
        Equal(read with { ChannelInfoOffset = 112, ChannelInfoLength = 2 },
            ClientRequestWire.DecodeRead(padded), "decoded read request with channel");

        var write = new ClientWriteRequest(0, 0, 20, FileId, 18, 19, 0, 0, 17, default, default);
        MatchPacket("write-request", CmdWrite, ClientRequestWire.EncodeWrite(write, [0xEE, 0x13], [0xAA, 0xBB, 0xCC]));
        ClientWriteRequest written = ClientRequestWire.DecodeWrite(Body("write-request"));
        Equal(write with
        {
            DataOffset = 114,
            Length = 3,
            ChannelInfoOffset = 112,
            ChannelInfoLength = 2,
            ChannelInformation = written.ChannelInformation,
            Data = written.Data
        }, written, "decoded write request");
        Equal("EE13", Convert.ToHexString(written.ChannelInformation.Span), "write channel bytes");

        var ioctl = new ClientIoctlRequest(flag, FileId, 0, 0, 22, 33, 44, 55, 66, Token);
        MatchPacket("ioctl-request", CmdIoctl, ClientRequestWire.EncodeIoctl(ioctl));
        ClientIoctlRequest control = ClientRequestWire.DecodeIoctl(Body("ioctl-request"));
        Equal(ioctl with { InputOffset = 120, InputCount = 3, Input = control.Input }, control,
            "decoded ioctl request");

        MatchPacket("directory-request", CmdQueryDirectory,
            ClientRequestWire.EncodeQueryDirectory(3, 6, 11, FileId, 1024, "α*.txt"));
        var query = new ClientQueryInfoRequest(4, 12, 512, 0, 0, flag, 5, FileId,
            ClientMetadataWire.EncodeQueryQuota(true, true, []));
        MatchPacket("query-request", CmdQueryInfo, ClientRequestWire.EncodeQueryInfo(query));
        ClientQueryInfoRequest queried = ClientRequestWire.DecodeQueryInfo(Body("query-request"));
        Equal(query with { InputBufferOffset = 104, InputBufferLength = 16, Input = queried.Input }, queried,
            "decoded query info request");

        var set = new ClientSetInfoRequest(1, 11, 0, 0, flag, FileId,
            ClientMetadataWire.EncodeLink(1, session, "📄"));
        MatchPacket("set-request", CmdSetInfo, ClientRequestWire.EncodeSetInfo(set));
        ClientSetInfoRequest assigned = ClientRequestWire.DecodeSetInfo(Body("set-request"));
        Equal(set with { BufferLength = 24, BufferOffset = 96, Input = assigned.Input }, assigned,
            "decoded set info request");
    }

    private static void TestResponses()
    {
        ClientFileMetadata metadata = new(Time, Time, Time, Time, 64, 17, 0x80);
        MatchPacket("session-response", CmdSessionSetup, ClientResponseWire.EncodeSessionSetup(5, Token));
        MatchPacket("session-empty-response", CmdSessionSetup, ClientResponseWire.EncodeSessionSetup(0, default));
        ClientSessionSetupResponse setup = ClientResponseWire.DecodeSessionSetup(Body("session-response"));
        Equal((ushort)5, setup.Flags, "setup response flags");
        Equal((ushort)72, setup.SecurityBufferOffset, "setup response token offset");
        Equal((ushort)3, setup.SecurityBufferLength, "setup response token length");

        MatchShared("tree-response", CmdTreeConnect,
            new TreeConnectResponse { ShareType = 2, ShareFlags = 7, Capabilities = 8, MaximalAccess = 9 }.Append);
        Equal(new ClientTreeConnectResponse(2, 7, 8, 9),
            ClientResponseWire.DecodeTreeConnect(Body("tree-response").Span), "tree response fields");
        Match("logoff-response", ClientResponseWire.EncodeEmpty(CmdLogoff));
        Match("disconnect-response", ClientResponseWire.EncodeEmpty(CmdTreeDisconnect));
        Match("flush-response", ClientResponseWire.EncodeEmpty(CmdFlush));
        Match("set-response", ClientResponseWire.EncodeEmpty(CmdSetInfo));
        Match("disconnect-reported-size", [(byte)ClientResponseWire.EmptyEncodedSize(CmdTreeDisconnect)]);
        ClientResponseWire.DecodeEmpty(CmdLogoff, Body("logoff-response").Span);
        ClientResponseWire.DecodeEmpty(CmdTreeDisconnect, Body("disconnect-response").Span);
        ClientResponseWire.DecodeEmpty(CmdFlush, Body("flush-response").Span);
        ClientResponseWire.DecodeEmpty(CmdSetInfo, Body("set-response").Span);

        var create = new ClientCreateResponse(6, 7, 8, metadata, FileId, 0, 0, default);
        MatchPacket("create-response", CmdCreate, ClientResponseWire.EncodeCreate(create, CreateContexts));
        ClientCreateResponse opened = ClientResponseWire.DecodeCreate(Body("create-response"));
        Equal(create with { CreateContextsOffset = 152, CreateContextsLength = 14, Contexts = opened.Contexts },
            opened, "create response fields");
        Equal(5U, U32(opened.Contexts.Span), "create response context next offset");

        MatchShared("close-response", CmdClose, new CloseResponse
        {
            Flags = 6,
            CreationTime = Time.Value,
            LastAccessTime = Time.Value,
            LastWriteTime = Time.Value,
            ChangeTime = Time.Value,
            AllocationSize = 64,
            EndOfFile = 17,
            FileAttributes = 0x80
        }.Append);
        Equal(new ClientCloseResponse(6, metadata),
            ClientResponseWire.DecodeClose(Body("close-response").Span), "close response fields");

        MatchPacket("read-response", CmdRead, ClientResponseWire.EncodeRead(0x99887766, [21, 22, 23]));
        ClientReadResponse read = ClientResponseWire.DecodeRead(Body("read-response"));
        Equal(new ClientReadResponse(16, 3, 0x99887766, default), read, "read response fields");
        MatchPacket("write-response", CmdWrite, ClientResponseWire.EncodeWrite(12, 34));
        Equal(new ClientWriteResponse(12, 34, 0, 0),
            ClientResponseWire.DecodeWrite(Body("write-response").Span), "write response fields");

        MatchPacket("ioctl-response", CmdIoctl, ClientResponseWire.EncodeIoctl(0x99887766, FileId, 19,
            new byte[] { 21, 22, 23 }, new byte[] { 31, 32 }));
        ClientIoctlResponse ioctl = ClientResponseWire.DecodeIoctl(Body("ioctl-response"));
        Equal(0x99887766U, ioctl.ControlCode, "ioctl response control code");
        Equal(ioctl.InputOffset, ioctl.OutputOffset, "ioctl response overlapping offsets");
        Equal("1F2017", Convert.ToHexString(ioctl.Input.Span), "ioctl response overlapping input");
        Equal("1F20", Convert.ToHexString(ioctl.Output.Span), "ioctl response output");

        MatchPacket("directory-response", CmdQueryDirectory,
            ClientResponseWire.EncodeInfo(new byte[] { 21, 22, 23 }));
        MatchPacket("query-response", CmdQueryInfo, ClientResponseWire.EncodeInfo(null));
        Equal("151617", Convert.ToHexString(ClientFileWire.InfoBuffer(Body("directory-response"),
            "query directory response").Span), "directory response output buffer");
    }

    private static void TestErrors()
    {
        byte[] small = ClientErrorWire.EncodeRequiredBufferLength(0x99887766);
        Match("small-buffer", small);
        Equal(0x99887766U, ClientErrorWire.DecodeRequiredBufferLength(Vector("small-buffer")), "small buffer length");

        Match("symbolic-link-error", ClientErrorWire.EncodeSymbolicLinkError(4, 1, "αβγ", "γβα"));
        ExpectInvalid(() => ClientErrorWire.DecodeSymbolicLinkError(Vector("symbolic-link-error")));
        Match("symbolic-link-reparse", ClientFileWire.EncodeSymlink("αβγ", "γβα", true));
        Equal("αβγ", ClientFileWire.DecodeSymlink(Vector("symbolic-link-reparse")), "symlink reparse target");

        byte[] contexts = ClientErrorWire.EncodeContexts([new(0x11223344, new byte[] { 11, 22, 33 }),
            new(0x55667788, small)]);
        Match("error-contexts", contexts);
        MatchPacket("compound-error", CmdCreate, ClientErrorWire.EncodeError(contexts, 2));
        MatchPacket("small-buffer-error", CmdCreate, ClientErrorWire.EncodeError(small));

        ClientErrorContext first = ClientErrorWire.DecodeContext(Vector("error-contexts"));
        Equal(0x11223344U, first.Id, "first error context ID");
        Equal(16, first.Next, "next error context alignment");
        Equal("0B1621", Convert.ToHexString(first.Data.Span), "first error context bytes");
        ClientErrorContext second = ClientErrorWire.DecodeContext(Vector("error-contexts").AsMemory(first.Next));
        Equal(0x55667788U, second.Id, "second error context ID");
        Equal(0x99887766U, ClientErrorWire.DecodeRequiredBufferLength(second.Data.Span), "second error context bytes");

        ClientErrorResponse error = ClientErrorWire.DecodeError(Body("compound-error"));
        Equal((byte)2, error.ContextCount, "error response context count");
        Equal(0U, error.ByteCount, "pinned error response length field");
    }

    private static void TestCreateBuffers()
    {
        const int bodyStart = 3 + HeaderSize;
        byte[] requests = Convert.FromHexString(
            "FF0000000010000400000000000000000051466964FF000000001000040000000000000000004D784163FF");
        ReadOnlyMemory<byte>[] requestContexts = [requests.AsMemory(1, 20), requests.AsMemory(22, 20)];
        var request = new ClientCreateRequest(0, 0, 2, 0, 0x00120089, 0, 7, 1, 0, 0, 0, 0, 0, "水📄", default);
        byte[] packet = ClientRequestWire.EncodeCreate(request, requestContexts);
        MatchPacket("create-ordinary-request", CmdCreate, packet);
        byte[] backing = PrefilledCreateBuffer(packet.Length);
        ClientRequestWire.EncodeCreate(backing.AsSpan(bodyStart), request, requestContexts);
        Match("create-ordinary-request-prefilled", backing);

        backing = PrefilledCreateBuffer(HeaderSize + 57);
        ClientRequestWire.EncodeCreate(backing.AsSpan(bodyStart), request with { Name = "" }, []);
        Match("create-empty-request-prefilled", backing);

        byte[] responses = Convert.FromHexString(
            "FF000000001000040000001800080000004D784163000000000000000089001200" +
            "FF0000000010000400000018002000000051466964000000000102030405060708090A0B0C0D0E0F10" +
            "00000000000000000000000000000000FF");
        ReadOnlyMemory<byte>[] responseContexts = [responses.AsMemory(1, 32), responses.AsMemory(34, 56)];
        var metadata = new ClientFileMetadata(Time, Time, Time, Time, 64, 17, 0x80);
        var response = new ClientCreateResponse(0, 0, 1, metadata, FileId, 0, 0, default);
        packet = ClientResponseWire.EncodeCreate(response, responseContexts);
        MatchPacket("create-ordinary-response", CmdCreate, packet);
        backing = PrefilledCreateBuffer(packet.Length);
        ClientResponseWire.EncodeCreate(backing.AsSpan(bodyStart), response, responseContexts);
        Match("create-ordinary-response-prefilled", backing);

        backing = PrefilledCreateBuffer(HeaderSize + 89);
        ClientResponseWire.EncodeCreate(backing.AsSpan(bodyStart), response, null);
        Match("create-empty-response-prefilled", backing);
    }

    private static byte[] PrefilledCreateBuffer(int packetSize)
    {
        var backing = new byte[3 + packetSize + 2];
        backing.AsSpan().Fill(0xA5);
        ((ReadOnlySpan<byte>)[0xA0, 0xB1, 0xC2]).CopyTo(backing);
        Header.Create(CmdCreate).EncodeAt(backing.AsSpan(3));
        return backing;
    }

    private static void TestRequestHeader()
    {
        // Async LOGOFF with both alternatives populated, from probe-go-internal-codecs.go.
        var request = new ClientRequestHeader(CmdLogoff, Flags: FlagAsyncCommand, ChannelSequence: 0x1234,
            Status: 0xfedcba98, TreeId: 0x11223344, AsyncId: 0x0102030405060708);
        byte[] packet = ClientRequestWire.EncodeEmpty(CmdLogoff);
        request.EncodeAt(packet);
        Equal("34120000", Convert.ToHexString(packet.AsSpan(8, 4)), "Go request channel sequence");
        Equal("0000000044332211", Convert.ToHexString(packet.AsSpan(32, 8)), "Go request tree ID");
        Equal(FlagAsyncCommand, U32(packet.AsSpan(16)), "Go request async flag");
        ClientRequestWire.DecodeEmpty(CmdLogoff, packet.Body());

        (request with { ChannelSequence = 0, TreeId = 0 }).EncodeAt(packet);
        Equal("98BADCFE", Convert.ToHexString(packet.AsSpan(8, 4)), "Go request fallback status");
        Equal("0807060504030201", Convert.ToHexString(packet.AsSpan(32, 8)), "Go request fallback async ID");

        var shared = Header.Create(CmdLogoff);
        shared.Status = request.Status;
        shared.Flags = request.Flags;
        shared.TreeId = request.TreeId;
        shared.AsyncId = request.AsyncId;
        shared.EncodeAt(packet);
        Equal("98BADCFE", Convert.ToHexString(packet.AsSpan(8, 4)), "shared header status");
        Equal("0807060504030201", Convert.ToHexString(packet.AsSpan(32, 8)), "shared header async ID");
    }

    private static void TestMetadata()
    {
        byte[] filetime = new byte[8];
        Put64(filetime, Time.Value);
        Match("filetime", filetime);
        Equal((uint)Time.Value, Time.LowDateTime, "FILETIME low field");
        Equal((uint)(Time.Value >> 32), Time.HighDateTime, "FILETIME high field");
        Match("hard-link", ClientMetadataWire.EncodeLink(1, 0x1020304050607080, "📄"));
        Match("hard-link-no-replace", ClientMetadataWire.EncodeLink(0, 0, @"données\水📄.txt"));
        Match("rename", ClientMetadataWire.EncodeRename(1, 7, "alpha"));
        Match("disposition", ClientMetadataWire.EncodeDisposition(1));
        Match("position", ClientMetadataWire.EncodePosition(-17));
        Equal(-17L, ClientMetadataWire.DecodePosition(Vector("position")), "position value");
        Match("end-of-file", ClientMetadataWire.EncodeEndOfFile(1234));
        Equal(1234L, ClientMetadataWire.DecodeEndOfFile(Vector("end-of-file")), "end-of-file value");

        var basic = new ClientFileBasicInformation(Time, default, Time, default, 0x80);
        Match("basic", ClientMetadataWire.EncodeBasic(basic));
        Equal(basic, ClientMetadataWire.DecodeBasic(Vector("basic")), "file basic fields");

        var sid = new ClientSid(1, 0x010203040506, new uint[] { 11, 22 });
        var bytes = new byte[sid.Size];
        sid.Encode(bytes);
        Match("sid", bytes);
        ClientSid decoded = ClientSid.Decode(Vector("sid"));
        Equal("S-1-0x102030405-11-22", decoded.ToString(), "pinned SID authority and string");
        var other = new ClientSid(2, 5, new uint[] { 33 });
        Match("quota-none", ClientMetadataWire.EncodeQueryQuota(true, true, []));
        Match("quota-one", ClientMetadataWire.EncodeQueryQuota(true, true, [sid]));
        Match("quota-many", ClientMetadataWire.EncodeQueryQuota(true, true, [sid, other]));

        ClientQuotaInformation quota = ClientMetadataWire.DecodeQuota(Vector("quota-info"));
        Equal(56U, quota.NextEntryOffset, "quota next offset");
        Equal(16U, quota.SidLength, "quota SID length");
        Equal(Time, quota.ChangeTime, "quota change time");
        Equal(22L, quota.QuotaUsed, "quota used");
        Equal(33L, quota.QuotaThreshold, "quota threshold");
        Equal(44L, quota.QuotaLimit, "quota limit");
        Equal(decoded.ToString(), quota.Sid.ToString(), "quota SID");

        ClientFileAllInformation all = ClientMetadataWire.DecodeAll(Vector("file-all"));
        ClientFileStandardInformation standard = all.Standard;
        string allFields = FormattableString.Invariant(
            $"{all.Basic.CreationTime.Nanoseconds},{all.Basic.FileAttributes},{standard.AllocationSize},{standard.EndOfFile},{standard.NumberOfLinks},{standard.DeletePending},{standard.Directory},{all.IndexNumber},{all.EaSize},{all.AccessFlags},{all.CurrentByteOffset},{all.Mode},{all.AlignmentRequirement},{all.Name}");
        Equal(Vectors["file-all-values"], allFields, "all file information");
    }

    private static void TestCopy()
    {
        ClientCopyResumeKey resume = ClientCopyWire.DecodeResumeKey(Vector("resume-key"));
        Equal(24, resume.Key.Length, "copy resume key size");
        Equal("0607", Convert.ToHexString(resume.Context.Span), "resume key context");

        var chunk = new ClientCopyChunk(123, 456, 789);
        byte[] bytes = new byte[24];
        chunk.Encode(bytes);
        Match("copy-chunk", bytes);
        Match("copy-chunks", ClientCopyWire.EncodeCopy(resume.Key.Span, [chunk, new(-1, 789, 8)]));
        Equal(new ClientCopyResponse(22, 33, 44), ClientCopyWire.DecodeCopy(Vector("copy-response")),
            "copy result fields");

        ClientDirectoryInformation directory = ClientFileWire.DecodeDirectoryEntry(Vector("directory-entry"));
        Equal(0U, directory.NextOffset, "directory next offset");
        Equal(57U, directory.FileIndex, "directory file index");
        Equal(8U, directory.NameLength, "directory name length");
        Equal("name", directory.Name, "directory name");
        Equal(Time, directory.Metadata.CreationTime, "directory entry timestamp");
        Equal(64L, directory.Metadata.AllocationSize, "directory allocation size");
        Equal(17L, directory.Metadata.EndOfFile, "directory size");
    }

    internal static ReadOnlyMemory<byte> Body(string name) => Vector(name).AsMemory(HeaderSize);
    private static byte[] Vector(string name) => Convert.FromHexString(Vectors[name]);

    private static void MatchShared(string name, ushort command, Action<ArrayBufferWriter<byte>> append)
    {
        var writer = new ArrayBufferWriter<byte>();
        Header.Create(command).Append(writer);
        append(writer);
        Match(name, writer.WrittenSpan);
    }

    private static void MatchPacket(string name, ushort command, byte[] packet)
    {
        Header.Create(command).EncodeAt(packet);
        Match(name, packet);
    }

    private static void Match(string name, ReadOnlySpan<byte> actual)
    {
        string bytes = Convert.ToHexString(actual).ToLowerInvariant();
        Equal(Vectors[name], bytes, name);
    }

    private static void ExpectInvalid(Action action)
    {
        try
        {
            action();
        }
        catch (SmbInvalidResponseException)
        {
            return;
        }
        throw new InvalidOperationException("An invalid Go fixture was accepted.");
    }

    private static void Equal<T>(T expected, T actual, string details)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"{details}: expected {expected}, got {actual}");
    }
}
