using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Smb.Wire;
using static Smb.Wire.FileSystemInformation;
using static Smb.Wire.WireConstants;
using static Smb.Wire.WireResponses;
using FileInfo = Smb.Wire.FileInfo;

var vectors = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "go-wire-vectors.txt"))
    .Select(line => line.Split(' ', 2))
    .ToDictionary(parts => parts[0], parts => parts[1]);
var data = new byte[] { 0xDE, 0xAD, 0xBE };
var output = new byte[] { 1, 2 };
var id = new WireId([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
Equal(id, new WireId((ReadOnlySpan<byte>)id));
var header = Header.Create(CmdNegotiate);
header.CreditCharge = 2;
header.Credit = 7;
header.Flags = FlagServerToRedir;
header.MessageId = 42;
header.TreeId = 0xFFFFFFFF;
header.SessionId = 0x1234;
Vector("header", header.Append);
header.Flags |= FlagAsyncCommand | FlagSigned;
header.AsyncId = 0x123456789ABCDE;
header.Signature = id;
header.NextCommand = 112;
header.Status = StatusPending;
Vector("async-header", header.Append);

var parsedHeader = new Header();
parsedHeader.Parse(Bin("header").AsSpan(3));
Equal((true, 0xFFFFFFFFu, 42UL, 0x1234UL), (parsedHeader.IsResponse, parsedHeader.TreeId, parsedHeader.MessageId, parsedHeader.SessionId));
Equal((CmdNegotiate, FlagServerToRedir, (ushort)7), (parsedHeader.Command, parsedHeader.Flags, parsedHeader.Credit),
    "upstream header command, flags and credit");
parsedHeader.Parse(Bin("async-header").AsSpan(3));
Equal((0x123456789ABCDEUL, 0xFFFFFFFFu, StatusPending), (parsedHeader.AsyncId, parsedHeader.TreeId, parsedHeader.Status));
var badHeader = Bin("header").AsSpan(3).ToArray();
badHeader[0] = 0xFF;
Fails("wire: bad protocol id (not an SMB2 packet)", () => parsedHeader.Parse(badHeader));
Fails("wire: header needs 64 bytes, got 0", () => parsedHeader.Parse([]));

var negotiate = new NegotiateResponse
{
    SecurityMode = SigningEnabled, DialectRevision = DialectSMB302, ServerGuid = id,
    Capabilities = CapLargeMTU, MaxTransactSize = 65536, MaxReadSize = 1048576,
    MaxWriteSize = 1048576, SystemTime = 1, ServerStartTime = 2, SecurityBuffer = data
};
Vector("negotiate-302", negotiate.Append);
negotiate.DialectRevision = DialectSMB311;
negotiate.Contexts = [new NegotiateContext(CtxPreauthIntegrity, data), new NegotiateContext(CtxSigning, new byte[] { 1, 0, 2, 0 })];
Vector("negotiate-311", negotiate.Append);
VerifyNegotiateBufferReuse(negotiate);

VerifyNegotiateRequest();
VerifyDialectViewGrowth();

Vector("session", new SessionSetupResponse { SessionFlags = SessionFlagEncryptData, SecurityBuffer = data }.Append);
var treeResponse = new TreeConnectResponse
{
    ShareType = ShareTypeDisk, ShareFlags = 0x8000, Capabilities = 8, MaximalAccess = 0x1F01FF
};
Vector("tree", treeResponse.Append);
VerifyFixedResponse("tree-disconnect", new TreeDisconnectResponse().Append);
VerifyFixedResponse("logoff", new LogoffResponse().Append);
Vector("error", new ErrorResponse { ErrorContextCount = 1, ErrorData = data }.Append);
Equal("ntstatus 0xC0000022", new NtStatusException(StatusAccessDenied).Message);

var sessionPacket = Packet(24, 25, data);
U16(sessionPacket, HeaderSize + 12, HeaderSize + 24);
U16(sessionPacket, HeaderSize + 14, (ushort)data.Length);
var sessionRequest = new SessionSetupRequest();
sessionRequest.Parse(sessionPacket);
Equal(true, sessionRequest.SecurityBuffer.Span.SequenceEqual(data));
var treePacket = Packet(8, 9, data);
U16(treePacket, HeaderSize + 2, 1);
U16(treePacket, HeaderSize + 4, HeaderSize + 8);
U16(treePacket, HeaderSize + 6, (ushort)data.Length);
var treeRequest = new TreeConnectRequest();
treeRequest.Parse(treePacket);
Equal((1u, true), ((uint)treeRequest.Flags, treeRequest.Path.Span.SequenceEqual(data)));

Vector("create", new CreateResponse
{
    FileId = id, OplockLevel = 1, Flags = 2, CreateAction = 3, CreationTime = 4,
    LastAccessTime = 5, LastWriteTime = 6, ChangeTime = 7, AllocationSize = 8,
    EndOfFile = 9, FileAttributes = 10
}.Append);
Vector("close", new CloseResponse
{
    Flags = 2, CreationTime = 4, LastAccessTime = 5, LastWriteTime = 6,
    ChangeTime = 7, AllocationSize = 8, EndOfFile = 9, FileAttributes = 10
}.Append);
Vector("read", writer => ReadResponseAppend(writer, data));
Vector("read-allocated", writer =>
{
    var response = ReadResponseAlloc(writer, 8);
    data.CopyTo(ReadResponseData(response.Span));
    ReadResponseSetCount(writer, response.Span, data.Length);
});
VerifyGrowableReadResponse();
Vector("write", writer => WriteResponseAppend(writer, 5));
Vector("query-info", writer => QueryInfoResponseAppend(writer, data));
VerifyFixedResponse("set-info", SetInfoResponseAppend);
VerifyFixedResponse("flush", FlushResponseAppend);
VerifyFixedFileResponses();
VerifyFixedResponse("lock", LockResponseAppend);
Vector("ioctl", writer => IoctlResponseAppend(writer, FSCTLPipeTransceive, id, data, output, 1));
Vector("ioctl-output-only", writer => IoctlResponseAppend(writer, FSCTLPipeTransceive, id, [], output, 1));
Vector("ioctl-input-only", writer => IoctlResponseAppend(writer, FSCTLPipeTransceive, id, data, [], 1));
VerifyFileRequests();
VerifyTreeGrowth(treeResponse);

var createName = Utf16ToBytes("dir/file.txt");
var createPacket = Packet(57, 57, createName);
U32(createPacket, HeaderSize + 36, FileOpenIf);
U16(createPacket, HeaderSize + 44, HeaderSize + 57);
U16(createPacket, HeaderSize + 46, (ushort)createName.Length);
var createRequest = new CreateRequest();
createRequest.Parse(createPacket);
Equal((FileOpenIf, "dir/file.txt"), (createRequest.CreateDisposition, Utf16FromBytes(createRequest.Name.Span)));
createPacket[HeaderSize + 57] = (byte)'f';
Equal("fir/file.txt", Utf16FromBytes(createRequest.Name.Span));
Fails("wire: create StructureSize = 56, want 57", () => createRequest.Parse(Packet(57, 56, [])));

var closePacket = Packet(24, 24, []);
U16(closePacket, HeaderSize + 2, CloseFlagPostQueryAttrib);
((ReadOnlySpan<byte>)id).CopyTo(closePacket.AsSpan(HeaderSize + 8));
var closeRequest = new CloseRequest();
closeRequest.Parse(closePacket);
Equal((CloseFlagPostQueryAttrib, (byte)15), (closeRequest.Flags, closeRequest.FileId[15]));

var readPacket = Packet(49, 49, []);
U32(readPacket, HeaderSize + 4, 100);
U32(readPacket, HeaderSize + 12, 1);
var readRequest = new ReadRequest();
readRequest.Parse(readPacket);
Throws<WireFormatException>(() => readRequest.Parse(readPacket.AsMemory(..^1)));
Equal((100u, 1UL << 32), (readRequest.Length, readRequest.Offset));
var writePacket = Packet(49, 49, data);
U16(writePacket, HeaderSize + 2, HeaderSize + 49);
U32(writePacket, HeaderSize + 4, (uint)data.Length);
var writeRequest = new WriteRequest();
writeRequest.Parse(writePacket);
Equal(true, writeRequest.Data.Span.SequenceEqual(data));
Fails("wire: write data out of range", () => writeRequest.Parse(writePacket.AsMemory(0, writePacket.Length - 1)));

var directoryPacket = Packet(33, 33, createName);
U16(directoryPacket, HeaderSize + 24, HeaderSize + 33);
U16(directoryPacket, HeaderSize + 26, (ushort)createName.Length);
var queryDirectory = new QueryDirectoryRequest();
queryDirectory.Parse(directoryPacket);
Equal("dir/file.txt", Utf16FromBytes(queryDirectory.FileName.Span));

var queryInfoPacket = Packet(41, 41, []);
((ReadOnlySpan<byte>)id).CopyTo(queryInfoPacket.AsSpan(HeaderSize + 24));
U32(queryInfoPacket, HeaderSize + 16, 0x00000005);
U32(queryInfoPacket, HeaderSize + 20, 0x00000002);
var queryInfo = new QueryInfoRequest();
queryInfo.Parse(queryInfoPacket);
queryInfo.Parse(queryInfoPacket.AsMemory(..^1));
Throws<WireFormatException>(() => queryInfo.Parse(queryInfoPacket.AsMemory(..^2)));
Equal((5u, 2u, (byte)15), (queryInfo.AdditionalInfo, queryInfo.Flags, queryInfo.FileId[15]));
var setInfoPacket = Packet(33, 33, data);
U32(setInfoPacket, HeaderSize + 4, (uint)data.Length);
U16(setInfoPacket, HeaderSize + 8, HeaderSize + 33);
var setInfo = new SetInfoRequest();
setInfo.Parse(setInfoPacket);
Equal(true, setInfo.Buffer.Span.SequenceEqual(data));

var lockPacket = Packet(48, 48, []);
U16(lockPacket, HeaderSize + 2, 1);
((ReadOnlySpan<byte>)id).CopyTo(lockPacket.AsSpan(HeaderSize + 8));
U32(lockPacket, HeaderSize + 24, 5);
U32(lockPacket, HeaderSize + 32, 10);
U32(lockPacket, HeaderSize + 40, LockFlagSharedLock);
var lockRequest = new LockRequest();
lockRequest.Parse(lockPacket);
Equal(id, lockRequest.FileId);
Equal((5UL, 10UL, LockFlagSharedLock), (lockRequest.Locks[0].Offset, lockRequest.Locks[0].Length, lockRequest.Locks[0].Flags));
var previousLocks = lockRequest.Locks;
var multiLockPacket = Packet(72, 48, []);
lockPacket.CopyTo(multiLockPacket, 0);
U16(multiLockPacket, HeaderSize + 2, 2);
U32(multiLockPacket, HeaderSize + 24, 7);
U32(multiLockPacket, HeaderSize + 48, 17);
U32(multiLockPacket, HeaderSize + 56, 3);
U32(multiLockPacket, HeaderSize + 64, LockFlagExclusiveLock);
lockRequest.Parse(multiLockPacket);
Equal(2, lockRequest.Locks.Length);
Equal((17UL, 3UL, LockFlagExclusiveLock), (lockRequest.Locks[1].Offset, lockRequest.Locks[1].Length, lockRequest.Locks[1].Flags));
Equal((5UL, 7UL), (previousLocks[0].Offset, lockRequest.Locks[0].Offset));
previousLocks[0].Length = 1;
Equal(10UL, lockRequest.Locks[0].Length);
Throws<WireFormatException>(() => lockRequest.Parse(multiLockPacket.AsMemory(..^1)));
U16(lockPacket, HeaderSize + 2, 0);
Throws<WireFormatException>(() => lockRequest.Parse(lockPacket));

var ioctlPacket = Packet(57, 57, data);
U32(ioctlPacket, HeaderSize + 4, FSCTLPipeTransceive);
U32(ioctlPacket, HeaderSize + 24, HeaderSize + 57);
U32(ioctlPacket, HeaderSize + 28, (uint)data.Length);
var ioctl = new IoctlRequest();
ioctl.Parse(ioctlPacket);
Equal((FSCTLPipeTransceive, true), (ioctl.CtlCode, ioctl.Input.Span.SequenceEqual(data)));

var basic = new FileBasicInformation { CreationTime = 4, LastAccessTime = 5, LastWriteTime = 6, ChangeTime = 7, FileAttributes = 10 };
var standard = new FileStandardInformation { AllocationSize = 8, EndOfFile = 9, NumberOfLinks = 11, DeletePending = 1, Directory = 1 };
Vector("basic", basic.Append);
Vector("standard", standard.Append);
Vector("all-information", writer => FileAllInformationAppend(writer, basic, standard));
var parsedBasic = new FileBasicInformation();
parsedBasic.Parse(Bin("basic").AsSpan(3));
Equal((basic.CreationTime, basic.LastAccessTime, basic.LastWriteTime, basic.ChangeTime, basic.FileAttributes),
    (parsedBasic.CreationTime, parsedBasic.LastAccessTime, parsedBasic.LastWriteTime, parsedBasic.ChangeTime, parsedBasic.FileAttributes));
Vector("directory", writer =>
{
    var first = AppendFileDirInfo(writer, new FileInfo { Name = "hello.txt", EndOfFile = 100, FileAttributes = 0x20 });
    var second = AppendFileDirInfo(writer, new FileInfo { Name = "b.txt" });
    SetNextEntryOffset(writer, first, second);
});
UnicodeDirectoryVector("id-both-directory", FileIdBothDirInfoMinSize, "E5652C673DD842DE", writer => AppendFileIdBothDirInfo(writer, new FileInfo
{
    Name = "日本🙂", CreationTime = 4, LastAccessTime = 5, LastWriteTime = 6,
    ChangeTime = 7, AllocationSize = 8, EndOfFile = 9, FileAttributes = 10
}));
VerifyDirectoryGrowth("dir", FileDirInfoMinSize, AppendFileDirInfo);
VerifyDirectoryGrowth("id-both-dir", FileIdBothDirInfoMinSize, AppendFileIdBothDirInfo);
var byteName = DecodeUtf8Name([0xe2, 0x82, (byte)'A', 0xe6, 0x97, 0xa5, 0xf0, 0x9f, 0x99, 0x82, 0xf0, 0x90, 0x80]);
Equal("\uFFFD\uFFFDA日🙂\uFFFD\uFFFD\uFFFD", byteName);
const string expectedByteName = "FDFFFDFF4100E5653DD842DEFDFFFDFFFDFF";
Equal(expectedByteName, Convert.ToHexString(Utf16ToBytes(byteName)));
UnicodeDirectoryVector("utf8-name-dir", FileDirInfoMinSize, expectedByteName,
    writer => AppendFileDirInfo(writer, new FileInfo { Name = byteName }));
UnicodeDirectoryVector("utf8-name-id-both", FileIdBothDirInfoMinSize, expectedByteName,
    writer => AppendFileIdBothDirInfo(writer, new FileInfo { Name = byteName }));
Equal("E5652C673DD842DE", Convert.ToHexString(Utf16ToBytes("日本🙂")));
Equal("FDFF4100FDFF000036D800DC", Convert.ToHexString(Utf16ToBytes("\uD800A\uDFFF\0\U0001D800")));
Equal("🙂", Utf16FromBytes([0x3D, 0xD8, 0x42, 0xDE, (byte)'Z']));
var isolatedSurrogates = Utf16FromBytes([0x00, 0xD8, 0x00, 0x00, 0xFF, 0xDF, 0xE5, 0x65]);
Equal("\uFFFD\0\uFFFD日", isolatedSurrogates);
Equal(vectors["utf16-isolated-surrogates"], Convert.ToHexString(Encoding.UTF8.GetBytes(isolatedSurrogates)));
Equal("", Utf16FromBytes([(byte)'Z']));
foreach (var name in new[] { "", "a", "hello.txt", "日本語", "日本🙂", "𐀀", "a\0日", "\\srv\\share" })
    Equal(name, Utf16FromBytes(Utf16ToBytes(name)));

foreach (var timestamp in new[]
{
    DateTimeOffset.FromFileTime(1).ToUniversalTime(),
    new DateTimeOffset(1965, 1, 2, 3, 4, 5, TimeSpan.FromHours(2)).AddTicks(1_234_567),
    DateTimeOffset.UnixEpoch.AddTicks(-1),
    DateTimeOffset.UnixEpoch,
    DateTimeOffset.UnixEpoch.AddTicks(1),
    new DateTimeOffset(2024, 1, 2, 3, 4, 5, TimeSpan.Zero),
    new DateTimeOffset(2035, 6, 7, 8, 9, 10, TimeSpan.Zero).AddTicks(5),
    DateTimeOffset.MaxValue
})
{
    var expected = (ulong)timestamp.ToFileTime();
    Equal(expected, Filetime.TimeToFiletime(timestamp));
    var decoded = Filetime.FiletimeToTime(expected);
    Equal(timestamp.ToUnixTimeSeconds(), decoded.UnixSeconds);
    Equal((int)(timestamp.UtcTicks % TimeSpan.TicksPerSecond) * 100, decoded.Nanoseconds);
    Equal(expected, Filetime.TimeToFiletime(decoded));
    Equal(timestamp, decoded.ToDateTimeOffset());
    Equal(true, decoded.TryToDateTimeOffset(out var projected));
    Equal(timestamp, projected);
}
Equal(0UL, Filetime.TimeToFiletime(DateTimeOffset.MinValue));
Equal(0UL, Filetime.TimeToFiletime(DateTimeOffset.MinValue.ToOffset(TimeSpan.FromHours(2))));
Equal(0UL, Filetime.TimeToFiletime(DateTimeOffset.FromFileTime(0)));
var zeroTime = Filetime.FiletimeToTime(0);
Equal(true, zeroTime.IsZero);
Equal(true, zeroTime.TryToDateTimeOffset(out var projectedZero));
Equal(default, projectedZero);
Equal(0UL, Filetime.TimeToFiletime(zeroTime));
var maximum = Filetime.FiletimeToTime(ulong.MaxValue);
Equal(new FiletimeTimestamp(1_833_029_933_770, 955_161_500), maximum);
Equal(ulong.MaxValue, Filetime.TimeToFiletime(maximum));
Equal(false, maximum.TryToDateTimeOffset(out _));
Equal(false, Filetime.FiletimeToTime((ulong)DateTimeOffset.MaxValue.ToFileTime() + 1).TryToDateTimeOffset(out _));
Equal(false, Filetime.TryTimeToFiletime(maximum with { Nanoseconds = maximum.Nanoseconds + 100 }, out _));
Equal(false, Filetime.TryTimeToFiletime(new FiletimeTimestamp(-11_644_473_600, -1), out var rejectedFiletime));
Equal(0UL, rejectedFiletime);
Equal(false, Filetime.TryTimeToFiletime(new FiletimeTimestamp(long.MaxValue, int.MaxValue), out _));
Equal(false, new FiletimeTimestamp(long.MinValue, int.MinValue).TryToDateTimeOffset(out _));
ExpectFiletimeRangeError(() => Filetime.TimeToFiletime(DateTimeOffset.FromFileTime(0).AddTicks(-1)));
ExpectFiletimeRangeError(() => Filetime.TimeToFiletime(new FiletimeTimestamp(-11_644_473_600, -100)));

// The pinned Go vectors document the historical unsigned conversion and wrapping.
var wrapped = Filetime.RawFiletimeToTime(1);
Equal(vectors["filetime-wrap"], $"{wrapped.UnixSeconds}:{wrapped.Nanoseconds}");
Equal(false, wrapped.TryToDateTimeOffset(out _));
Equal(1UL, Filetime.TimeToRawFiletime(wrapped));
Equal(vectors["filetime-nanos"], Filetime.TimeToFiletime(new FiletimeTimestamp(1, 567)).ToString());
const string partsPrefix = "filetime-parts-";
foreach (var (name, expected) in vectors.Where(pair => pair.Key.StartsWith(partsPrefix, StringComparison.Ordinal)))
{
    var parts = name[partsPrefix.Length..].Split(',');
    var time = new FiletimeTimestamp(long.Parse(parts[0]), int.Parse(parts[1]));
    Equal(ulong.Parse(expected), Filetime.TimeToRawFiletime(time), name);
}
foreach (var (time, expected) in new[]
{
    (new FiletimeTimestamp(1, -1), DateTimeOffset.UnixEpoch.AddSeconds(1).AddTicks(-1)),
    (new FiletimeTimestamp(253402300800, -1), DateTimeOffset.MaxValue),
    (new FiletimeTimestamp(-62135596801, 1000000100), DateTimeOffset.MinValue.AddTicks(1))
})
{
    Equal(true, time.TryToDateTimeOffset(out var actual));
    Equal(expected, actual);
    Equal(expected, time.ToDateTimeOffset());
}
Equal(false, new FiletimeTimestamp(-62135596800, -1).TryToDateTimeOffset(out _));
Equal(false, new FiletimeTimestamp(253402300800, 0).TryToDateTimeOffset(out _));
VerifyRawFiletimeCalendar();
Console.WriteLine($"Passed SMB wire checks against the {vectors.Count}-vector Go fixture and UTF-16LE filename expectations.");

static void ExpectFiletimeRangeError(Func<ulong> encode)
{
    try { _ = encode(); }
    catch (ArgumentOutOfRangeException) { return; }
    throw new Exception("Expected an out-of-range FILETIME encoding.");
}

void VerifyRawFiletimeCalendar()
{
    var calendarVectors = vectors.Where(pair => pair.Key.StartsWith("filetime-calendar-", StringComparison.Ordinal)).ToArray();
    Equal(9, calendarVectors.Length, "FILETIME calendar fixture count");
    foreach (var (name, expected) in calendarVectors)
    {
        var fields = expected.Split('\t');
        var input = ReadTimestamp(fields[0]);
        var filetime = ulong.Parse(fields[4], CultureInfo.InvariantCulture);
        Equal(input, input.Normalize(), name);
        Equal(filetime, Filetime.TimeToRawFiletime(input), name);
        var date = VerifyProjection(input, fields[2], name);
        if (date is { } utc)
        {
            var offset = TimeSpan.FromSeconds(int.Parse(fields[1], CultureInfo.InvariantCulture));
            var local = utc.ToOffset(offset);
            var dateParts = new FiletimeTimestamp(local.ToUnixTimeSeconds(), (int)(local.UtcTicks % TimeSpan.TicksPerSecond) * 100);
            Equal(ulong.Parse(fields[3], CultureInfo.InvariantCulture), Filetime.TimeToRawFiletime(dateParts), name);
        }

        var decoded = Filetime.RawFiletimeToTime(filetime);
        Equal(ReadTimestamp(fields[5]), decoded, name);
        Equal(filetime, Filetime.TimeToRawFiletime(decoded), name);
        VerifyProjection(decoded, fields[6], name);
    }

    static FiletimeTimestamp ReadTimestamp(string text)
    {
        var parts = text.Split(',');
        return new FiletimeTimestamp(long.Parse(parts[0], CultureInfo.InvariantCulture), int.Parse(parts[1], CultureInfo.InvariantCulture), bool.Parse(parts[2]));
    }

    static DateTimeOffset? VerifyProjection(FiletimeTimestamp time, string expected, string name)
    {
        if (expected == "-")
        {
            Equal(false, time.TryToDateTimeOffset(out var rejected), name);
            Equal(default, rejected, name);
            try { _ = time.ToDateTimeOffset(); }
            catch (ArgumentOutOfRangeException) { return null; }
            throw new Exception($"{name}: Expected an out-of-range calendar projection.");
        }

        var expectedDate = DateTimeOffset.ParseExact(expected, "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'",
            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
        Equal(true, time.TryToDateTimeOffset(out var date), name);
        Equal(true, expectedDate.EqualsExact(date), name);
        Equal(true, expectedDate.EqualsExact(time.ToDateTimeOffset()), name);
        return date;
    }
}

void VerifyFileRequests()
{
    var create = LoadRequest("create-context-request");
    var opened = new CreateRequest();
    opened.Parse(create);
    int nameStart = BinaryPrimitives.ReadUInt16LittleEndian(create.Span[(HeaderSize + 44)..]);
    create.Span[nameStart] = (byte)'D';
    Equal(vectors["create-context-fields"],
        $"{opened.RequestedOplockLevel:X2}:{opened.DesiredAccess:X8}:{opened.FileAttributes:X8}:{opened.ShareAccess:X8}:" +
        $"{opened.CreateDisposition:X8}:{opened.CreateOptions:X8}:{Convert.ToHexString(opened.Name.Span)}");

    var query = LoadRequest("query-info-input-request");
    var queried = new QueryInfoRequest();
    queried.Parse(query);
    query.Span[HeaderSize + 24] = 0xFF;
    // This capture has zero AdditionalInformation and Flags at offsets 16 and 20.
    Equal("01:0F:00001000:00000000:00000000:000102030405060708090A0B0C0D0E0F",
        $"{queried.InfoType:X2}:{queried.FileInfoClass:X2}:{queried.OutputBufferLength:X8}:" +
        $"{queried.AdditionalInfo:X8}:{queried.Flags:X8}:{Hex(queried.FileId)}");

    var set = LoadRequest("set-info-padded-request");
    var updated = new SetInfoRequest();
    updated.Parse(set);
    int setOffset = BinaryPrimitives.ReadUInt16LittleEndian(set.Span[(HeaderSize + 8)..]);
    set.Span[HeaderSize + 16] = 0xFF;
    set.Span[setOffset + 16] = 0x03;
    Equal(vectors["set-info-padded-fields"],
        $"{updated.InfoType:X2}:{updated.FileInfoClass:X2}:{Hex(updated.FileId)}:{Convert.ToHexString(updated.Buffer.Span)}");

    var write = LoadRequest("write-padded-request");
    var written = new WriteRequest();
    written.Parse(write);
    int writeOffset = BinaryPrimitives.ReadUInt16LittleEndian(write.Span[(HeaderSize + 2)..]);
    write.Span[HeaderSize + 16] = 0xFF;
    write.Span[writeOffset] = (byte)'W';
    Equal(vectors["write-padded-fields"],
        $"{written.Length:X8}:{written.Offset:X16}:{Hex(written.FileId)}:{Convert.ToHexString(written.Data.Span)}");

    Memory<byte> LoadRequest(string name)
    {
        const int prefix = 5;
        var packet = Bin(name);
        var storage = new byte[prefix + packet.Length];
        packet.CopyTo(storage, prefix);
        return storage.AsMemory(prefix);
    }

    static string Hex(WireId value) => Convert.ToHexString((ReadOnlySpan<byte>)value);
}

void VerifyTreeGrowth(TreeConnectResponse response)
{
    byte[] prefix = [0xA0, 0xB1, 0xC2];
    foreach (var room in new[] { 1, 3, 7, 11, 15 })
    {
        var writer = new ArrayBufferWriter<byte>(prefix.Length + room);
        var original = writer.GetMemory(writer.Capacity);
        original.Span.Fill(0xFF);
        writer.Write(prefix);
        response.Append(writer);
        Equal(vectors["tree"], Convert.ToHexString(writer.WrittenSpan), $"tree packet with {room} bytes free");
        Equal(vectors[$"tree-growth-{room}"], Convert.ToHexString(original.Span), $"tree retained storage with {room} bytes free");
    }
}

void VerifyFixedFileResponses()
{
    var close = new CloseResponse
    {
        Flags = CloseFlagPostQueryAttrib, FileAttributes = 0x2022,
        CreationTime = 132537600000000000, LastAccessTime = 132537600010000017,
        LastWriteTime = 132537600020000123, ChangeTime = 132537600031234567,
        AllocationSize = 0x387655000, EndOfFile = 0x387654321
    };
    var create = new CreateResponse
    {
        FileId = id, OplockLevel = 1, CreateAction = FileOpened, FileAttributes = close.FileAttributes,
        CreationTime = close.CreationTime, LastAccessTime = close.LastAccessTime,
        LastWriteTime = close.LastWriteTime, ChangeTime = close.ChangeTime,
        AllocationSize = close.AllocationSize, EndOfFile = close.EndOfFile
    };
    VerifyFixedResponse("create-reused", create.Append);
    VerifyFixedResponse("close-reused", close.Append);
    VerifyFixedResponse("write-reused", writer => WriteResponseAppend(writer, 0xD34E5));
}

void VerifyFixedResponse(string name, Action<ArrayBufferWriter<byte>> append)
{
    var expected = Bin(name);
    byte[] prefix = [0xA0, 0xB1, 0xC2];
    foreach (var capacity in new[] { expected.Length + 1, expected.Length - 1 })
    {
        var writer = new ArrayBufferWriter<byte>(capacity);
        var original = writer.GetMemory(capacity);
        original.Span.Fill(0xFF);
        writer.Write(prefix);
        var beforeAppend = original.ToArray();

        append(writer);

        Equal(vectors[name], Convert.ToHexString(writer.WrittenSpan), $"{name} with capacity {capacity}");
        if (capacity > expected.Length)
        {
            Equal(true, original.Span[..expected.Length].SequenceEqual(expected), $"{name} reuses caller storage");
            Equal((byte)0xFF, original.Span[expected.Length], $"{name} preserves the trailing byte");
        }
        else
        {
            Equal(true, original.Span.SequenceEqual(beforeAppend), $"{name} leaves the original storage intact on growth");
        }
    }
}

void VerifyDirectoryGrowth(string name, int fixedSize, Func<ArrayBufferWriter<byte>, FileInfo, int> appendEntry)
{
    byte[] prefix = [0xA0, 0xB1, 0xC2];
    var info = new FileInfo { Name = "abc", EndOfFile = 123, FileAttributes = 0x20 };
    foreach (var room in new[] { fixedSize + 1, fixedSize + 7 })
    {
        var writer = new ArrayBufferWriter<byte>(prefix.Length + room);
        var original = writer.GetMemory(writer.Capacity);
        original.Span.Fill(0xFF);
        writer.Write(prefix);
        Equal(prefix.Length, appendEntry(writer, info), "entry start after growth");
        Equal(vectors[$"{name}-growth-packet"], Convert.ToHexString(writer.WrittenSpan), $"{name} packet with {room} bytes free");
        Equal(vectors[$"{name}-growth-{room}-old"], Convert.ToHexString(original.Span), $"{name} retained storage with {room} bytes free");
    }
}

void VerifyGrowableReadResponse()
{
    const int start = 3;
    const int length = 8;
    var expected = Bin("read-allocated");
    Memory<byte> storage = expected[..start];
    var original = storage;

    Throws<ArgumentOutOfRangeException>(() => ReadResponseAlloc(ref storage, -1, length));
    Throws<ArgumentOutOfRangeException>(() => ReadResponseAlloc(ref storage, start + 1, length));
    Throws<ArgumentOutOfRangeException>(() => ReadResponseAlloc(ref storage, start, -1));
    Throws<OverflowException>(() => ReadResponseAlloc(ref storage, start, int.MaxValue - 16));
    Equal(original, storage, "invalid READ reservations leave the supplied storage in place");
    Equal(true, storage.Span.SequenceEqual(expected.AsSpan(0, start)), "invalid reservations preserve the prefix bytes");

    var reservation = ReadResponseAlloc(ref storage, start, length);
    data.CopyTo(ReadResponseData(reservation, start).Span);
    var reserved = Convert.ToHexString(reservation.Span);
    Throws<ArgumentOutOfRangeException>(() => ReadResponseSetCount(reservation, start, -1));
    Throws<ArgumentOutOfRangeException>(() => ReadResponseSetCount(reservation, start, length + 1));
    Equal(reserved, Convert.ToHexString(reservation.Span), "invalid counts preserve the entire reservation");
    var committed = ReadResponseSetCount(reservation, start, data.Length);
    Equal(true, committed.Span.SequenceEqual(expected), "READ commit after invalid counts matches the Go vector");

    var grown = storage;
    var empty = ReadResponseAlloc(ref storage, start, 0);
    Equal(grown, storage, "shorter reservations reuse grown storage");
    Equal(0, ReadResponseData(empty, start).Length, "zero-byte payload");
    Throws<ArgumentOutOfRangeException>(() => ReadResponseSetCount(empty, start, 1));
    Equal(empty, ReadResponseSetCount(empty, start, 0), "zero-byte commit");
}

void VerifyNegotiateRequest()
{
    var body = Bin("negotiate-request-311");
    var dialects = new ushort[] { DialectSMB311, DialectSMB302 };
    var contexts = new List<NegotiateContext>
    {
        new NegotiateContext(CtxPreauthIntegrity, body.AsMemory(48, 38)),
        new NegotiateContext(CtxSigning, new byte[] { 1, 0, 1, 0 })
    };
    var request = new NegotiateRequest
    {
        SecurityMode = SigningEnabled, Capabilities = CapLargeMTU, ClientGuid = id,
        Dialects = dialects, Contexts = contexts
    };
    Equal(true, ReferenceEquals(dialects, request.Dialects), "constructed dialects");
    Equal(true, ReferenceEquals(contexts, request.Contexts), "constructed contexts");

    var input = new byte[3 + body.Length];
    body.CopyTo(input, 3);
    var packetBody = input.AsMemory(3);
    request.Parse(packetBody);
    var guid = request.ClientGuid;
    var parsedId = Convert.ToHexString((ReadOnlySpan<byte>)guid);
    var parsedDialects = string.Join(",", request.Dialects.Select(dialect => $"{dialect:X4}"));
    var parsedContexts = string.Join(",", request.Contexts.Select(context => $"{context.Type:X4}-{Convert.ToHexString(context.Data.Span)}"));
    Equal(vectors["negotiate-request-fields"], $"{request.SecurityMode:X4}:{request.Capabilities:X8}:{parsedId}:{parsedDialects}:{parsedContexts}");
    Equal(DialectSMB302, dialects[0], "parse overwrites supplied dialects");
    Equal(2, contexts.Count, "parse refills supplied context list");
    Equal(true, contexts[0].Data.Equals(packetBody.Slice(48, 38)), "parse overwrites supplied context entries");

    var reusedDialects = request.Dialects;
    var reusedContexts = request.Contexts;
    request.Parse(packetBody);
    Equal(true, ReferenceEquals(reusedDialects, request.Dialects), "reuse parsed dialect array");
    Equal(true, ReferenceEquals(reusedContexts, request.Contexts), "reuse parsed context list");
    input[3 + 54] = 0xAB;
    Equal((byte)0xAB, request.Contexts[0].Data.Span[6], "borrow preauth salt from input");

    var editedContexts = new List<NegotiateContext> { request.Contexts[1], request.Contexts[0] };
    editedContexts[0] = editedContexts[0] with { Data = new byte[] { 1, 0, 2, 0 } };
    (dialects[0], dialects[1]) = (DialectSMB311, DialectSMB302);
    request.Dialects = dialects;
    request.Contexts = editedContexts;
    input[3 + 54] = 0xCD;
    Equal((DialectSMB311, DialectSMB302), (request.Dialects[0], request.Dialects[1]), "replace dialect order");
    Equal((CtxSigning, CtxPreauthIntegrity), (request.Contexts[0].Type, request.Contexts[1].Type), "replace context order");
    Equal((byte)2, request.Contexts[0].Data.Span[2], "replace context data");
    Equal((byte)0xCD, request.Contexts[1].Data.Span[6], "retain borrowed data in replacement context");

    request.Parse(body);
    Equal(DialectSMB302, dialects[0], "reparse overwrites replacement dialects");
    Equal((2, CtxPreauthIntegrity, (byte)0), (editedContexts.Count, editedContexts[0].Type, editedContexts[0].Data.Span[6]),
        "reparse refills replacement contexts");
    Equal(true, ReferenceEquals(editedContexts, request.Contexts), "reparse keeps replacement list");
    Equal((CtxPreauthIntegrity, (byte)0), (request.Contexts[0].Type, request.Contexts[0].Data.Span[6]), "reparse replaces offers");

    var legacyBody = new byte[42];
    U16(legacyBody, 0, 36);
    U16(legacyBody, 2, 3);
    U16(legacyBody, 4, SigningEnabled);
    U16(legacyBody, 36, DialectSMB202);
    U16(legacyBody, 38, DialectSMB21);
    U16(legacyBody, 40, DialectSMB302);
    request.Parse(legacyBody);
    Equal(true, request.Dialects.AsSpan().SequenceEqual<ushort>([DialectSMB202, DialectSMB21, DialectSMB302]));
    Equal(0, request.Contexts.Count, "legacy negotiate clears contexts");
    Equal(0, editedContexts.Count, "cleared count is visible through the caller's list");

    Fails("wire: negotiate declares 2 dialects but body is 39 bytes", () => request.Parse(body.AsMemory(0, 39)));
    Fails("wire: negotiate context header truncated", () => request.Parse(body.AsMemory(0, 95)));
    Fails("wire: negotiate context data truncated", () => request.Parse(body.AsMemory(0, 99)));

    VerifyNegotiateReuse(body);
}

static void VerifyNegotiateReuse(byte[] body)
{
    var dialects = new ushort[] { DialectSMB202, DialectSMB311 };
    var contexts = new NegotiateContext[]
    {
        new NegotiateContext(CtxPreauthIntegrity, body.AsMemory(48, 38)), new NegotiateContext(CtxSigning, body.AsMemory(96, 4))
    };
    var request = new NegotiateRequest { Dialects = dialects, Contexts = contexts };
    var sameLength = body.ToArray();
    U16(sameLength, 36, DialectSMB30);
    U16(sameLength, 88, CtxEncryption);
    sameLength[54] = 0xAA;
    request.Parse(sameLength);
    Equal(true, ReferenceEquals(dialects, request.Dialects), "reuse supplied dialect array");
    Equal(true, ReferenceEquals(contexts, request.Contexts), "reuse supplied context array");
    Equal((DialectSMB30, DialectSMB311), (dialects[0], dialects[1]), "same-size dialect alias");
    Equal((CtxPreauthIntegrity, CtxEncryption, (byte)0xAA), (contexts[0].Type, contexts[1].Type, contexts[0].Data.Span[6]), "same-size context alias");

    var shorter = body[..88];
    U16(shorter, 2, 1);
    U16(shorter, 32, 1);
    U16(shorter, 36, DialectSMB311);
    shorter[54] = 0xBB;
    request.Parse(shorter);
    Equal((1, 1), (request.Dialects.Length, request.Contexts.Count), "shrunken offers");
    Equal((DialectSMB311, DialectSMB311), (dialects[0], dialects[1]), "shrinking updates the dialect prefix");
    Equal((CtxEncryption, (byte)0xBB), (contexts[1].Type, contexts[0].Data.Span[6]), "shrinking updates the context prefix");

    request.Parse(body);
    Equal(true, ReferenceEquals(dialects, request.Dialects), "regrowth restores the supplied dialect array");
    Equal(true, ReferenceEquals(contexts, request.Contexts), "regrowing within the context array restores the full view");
    Equal(CtxSigning, contexts[1].Type, "regrowth updates the context alias");

    var longer = new byte[128];
    body.AsSpan(0, 40).CopyTo(longer);
    body.AsSpan(40).CopyTo(longer.AsSpan(48));
    U32(longer, 28, HeaderSize + 48);
    U16(longer, 2, 3);
    U16(longer, 32, 3);
    U16(longer, 36, DialectSMB21);
    U16(longer, 38, DialectSMB30);
    U16(longer, 40, DialectSMB311);
    longer[62] = 0xCC;
    U16(longer, 112, CtxEncryption);
    U16(longer, 114, 4);
    U16(longer, 120, 1);
    U16(longer, 122, 1);
    var previousDialects = request.Dialects;
    request.Parse(longer);
    Equal((DialectSMB21, DialectSMB30), (previousDialects[0], previousDialects[1]), "growth updates the dialect prefix");
    Equal((3, 3, CtxEncryption), (request.Dialects.Length, request.Contexts.Count, request.Contexts[2].Type), "grown offers");
    Equal((byte)0xCC, contexts[0].Data.Span[6], "growth updates the context prefix");
    longer[62] = 0xDD;
    Equal(((byte)0xDD, (byte)0xDD), (request.Contexts[0].Data.Span[6], contexts[0].Data.Span[6]), "new and old contexts borrow the input");

    NegotiateContext[] backing = [new NegotiateContext(CtxNetname, default), .. contexts, new NegotiateContext(CtxTransport, default)];
    var segment = new ArraySegment<NegotiateContext>(backing, 1, 2);
    request.Contexts = segment;
    request.Parse(shorter);
    Equal(1, request.Contexts.Count, "shorter context segment");
    Equal((byte)0xBB, segment[0].Data.Span[6], "parse updates the segment's backing array");
    request.Parse(longer);
    Equal((byte)0xDD, backing[1].Data.Span[6], "growth updates the original segment prefix");
    Equal(CtxSigning, backing[2].Type, "growth fills the original segment before detaching");
    Equal((CtxNetname, CtxTransport), (backing[0].Type, backing[3].Type), "parse stays within segment bounds");
    Equal(3, request.Contexts.Count, "grown context segment");
    request.Parse(body);
    Equal((byte)0xDD, backing[1].Data.Span[6], "reparse after growth uses the new backing storage");

    var list = new List<NegotiateContext>(contexts);
    request.Contexts = list;
    request.Parse(longer);
    Equal(true, ReferenceEquals(list, request.Contexts), "growth reuses the supplied list");
    Equal((3, CtxEncryption), (list.Count, list[2].Type), "the caller's list sees the grown offers");

    var readOnly = Array.AsReadOnly(contexts);
    request.Contexts = readOnly;
    request.Parse(body);
    Equal((byte)0xDD, readOnly[0].Data.Span[6], "read-only context alias is untouched");
    Equal((byte)0, request.Contexts[0].Data.Span[6], "parse replaces read-only collection");

    request.Contexts = contexts;
    Fails("wire: negotiate context data truncated", () => request.Parse(body.AsMemory(0, 99)));
    Equal(1, request.Contexts.Count, "a truncated parse exposes only completed contexts");
    Equal(CtxSigning, contexts[1].Type, "a truncated parse leaves the unwritten context unchanged");
}

static void VerifyNegotiateBufferReuse(NegotiateResponse response)
{
    // Use the context collection type supplied by the server on the normal NEGOTIATE path.
    response.Contexts = response.Contexts.ToList();
    var buffer = new ArrayBufferWriter<byte>(256);
    for (var i = 0; i < 256; i++)
    {
        buffer.ResetWrittenCount();
        response.Append(buffer);
    }
    var before = GC.GetAllocatedBytesForCurrentThread();
    for (var i = 0; i < 256; i++)
    {
        buffer.ResetWrittenCount();
        response.Append(buffer);
    }
    Equal(0L, GC.GetAllocatedBytesForCurrentThread() - before, "encoding 256 SMB 3.1.1 responses into reused storage");
}

static void VerifyDialectViewGrowth()
{
    static byte[] Offer(ushort count, ushort value = DialectSMB302)
    {
        var body = new byte[36 + 2 * count];
        U16(body, 0, 36);
        U16(body, 2, count);
        for (var i = 0; i < count; i++)
            U16(body, 36 + 2 * i, value);
        return body;
    }

    // Capacities observed through the pinned Go 1.26.0 NegotiateRequest.Parse.
    (int Initial, ushort Count, int Capacity)[] cases =
    [
        (0, 1, 4), (0, 5, 8), (0, 9, 16), (0, 513, 896), (0, ushort.MaxValue, 73728),
        (3, 4, 8), (5, 6, 12), (9, 10, 24), (257, 258, 576), (1000, 1001, 1536),
        (12345, 12346, 16384), (65534, ushort.MaxValue, 86016)
    ];
    foreach (var (initial, count, capacity) in cases)
    {
        var receiver = new NegotiateRequest { Dialects = new ushort[initial] };
        var view = receiver.ParseWithDialectView(Offer(count));
        Equal(true, MemoryMarshal.TryGetArray<ushort>(view, out var backing));
        Equal(((int)count, capacity), (view.Length, backing.Array!.Length), $"growth from {initial} for {count} dialects");
    }

    var request = new NegotiateRequest();
    var one = request.ParseWithDialectView(Offer(1));
    var four = request.ParseWithDialectView(Offer(4));
    four.Span[0] = DialectSMB21;
    Equal(DialectSMB21, one.Span[0], "a fresh view shares the next four-dialect offer");
    var five = request.ParseWithDialectView(Offer(5, DialectSMB202));
    five.Span[0] = DialectSMB30;
    Equal(true, four.Span.SequenceEqual<ushort>([DialectSMB202, DialectSMB202, DialectSMB202, DialectSMB202]),
        "growth fills the old storage before detaching");

    var legacy = new NegotiateRequest();
    legacy.Parse(Offer(3));
    var three = legacy.Dialects;
    legacy.Parse(Offer(1, DialectSMB21));
    var shorter = legacy.Dialects;
    Equal((DialectSMB21, DialectSMB302), (three[0], three[1]), "shrinking updates the retained legacy prefix");
    legacy.Parse(Offer(3, DialectSMB30));
    Equal(true, ReferenceEquals(three, legacy.Dialects), "regrowth restores the original legacy array");
    Equal(DialectSMB30, shorter[0], "regrowth also updates the shorter legacy array");

    ushort[] reserved = [7, 8, 9];
    legacy.SetDialectStorage(new ArraySegment<ushort>(reserved, 1, 1), 0);
    Equal(0, legacy.Dialects.Length);
    legacy.Parse(Offer(1, DialectSMB21));
    Throws<ArgumentOutOfRangeException>(() => legacy.SetDialectStorage(default, 1));
    Throws<ArgumentOutOfRangeException>(() => legacy.SetDialectStorage(reserved, -1));
    Equal(true, legacy.DialectView.Equals(reserved.AsMemory(1, 1)));
    Equal(true, reserved.AsSpan().SequenceEqual<ushort>([7, DialectSMB21, 9]));
    Equal(true, legacy.Dialects.AsSpan().SequenceEqual<ushort>([DialectSMB21]));

    NegotiateContext[] contexts = [new NegotiateContext(CtxNetname, default)];
    legacy.SetContextStorage(contexts, 1);
    Throws<ArgumentOutOfRangeException>(() => legacy.SetContextStorage(contexts, 2));
    Throws<ArgumentOutOfRangeException>(() => legacy.SetContextStorage(contexts, -1));
    Equal(CtxNetname, legacy.Contexts.Single().Type);
    legacy.SetDialectStorage(default, 0);
    legacy.SetContextStorage(default, 0);
    Equal((0, 0), (legacy.DialectView.Length, legacy.Contexts.Count));
}

// Keep the fixed fields from the Go capture, with a full UTF-16LE name and its own padding.
void UnicodeDirectoryVector(string key, int fixedSize, string nameHex, Action<ArrayBufferWriter<byte>> append)
{
    const int prefix = 3;
    var name = Convert.FromHexString(nameHex);
    var expected = new byte[prefix + ((fixedSize + name.Length + 7) & ~7)];
    Bin(key).AsSpan(0, prefix + fixedSize).CopyTo(expected);
    System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(expected.AsSpan(prefix + 60), (uint)name.Length);
    name.CopyTo(expected, prefix + fixedSize);
    var writer = new ArrayBufferWriter<byte>();
    writer.Write(expected.AsSpan(0, prefix));
    append(writer);
    Equal(Convert.ToHexString(expected), Convert.ToHexString(writer.WrittenSpan), key);
}

void Vector(string name, Action<ArrayBufferWriter<byte>> append)
{
    var writer = new ArrayBufferWriter<byte>();
    writer.Write<byte>([0xA0, 0xB1, 0xC2]);
    append(writer);
    Equal(vectors[name], Convert.ToHexString(writer.WrittenSpan), name);
}

byte[] Bin(string name) => Convert.FromHexString(vectors[name]);
static void Equal<T>(T expected, T actual, string? description = null)
{
    if (!EqualityComparer<T>.Default.Equals(expected, actual))
        throw new InvalidOperationException($"{description} expected {expected}, got {actual}");
}

static void Fails(string message, Action action)
{
    try
    {
        action();
    }
    catch (WireFormatException ex)
    {
        Equal(message, ex.Message);
        return;
    }

    throw new InvalidOperationException($"Expected wire failure {message}");
}

static void Throws<T>(Action action) where T : Exception
{
    try
    {
        action();
    }
    catch (T)
    {
        return;
    }

    throw new InvalidOperationException($"Expected {typeof(T).Name}");
}

static byte[] Packet(int fixedLength, ushort structureSize, ReadOnlySpan<byte> payload)
{
    var packet = new byte[HeaderSize + fixedLength + payload.Length];
    U16(packet, HeaderSize, structureSize);
    payload.CopyTo(packet.AsSpan(HeaderSize + fixedLength));
    return packet;
}

static void U16(Span<byte> bytes, int index, ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(bytes[index..], value);
static void U32(Span<byte> bytes, int index, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(bytes[index..], value);
