using System.Text;
using Smb.Authentication;
using Smb.Client;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

if (args is ["measure-metadata", var offsets, .. var verifiedZone] && verifiedZone.Length <= 1)
{
    MetadataMeasurements.Run(offsets, verifiedZone.SingleOrDefault());
    return;
}

if (args is ["filesystem-reference", ..])
{
    await NamedFilesystemTests.RunAsync(args[1..]);
    return;
}

if (args is ["exact-local-offsets", .. var systemZone] && systemZone.Length <= 1)
{
    await ResponseBufferTests.RunExactLocalFileTimesAsync(systemZone.SingleOrDefault());
    return;
}

if (args.Length != 0 && !string.Equals(args[0], "interop", StringComparison.Ordinal))
    throw new ArgumentException("Expected 'interop', 'filesystem-reference', 'exact-local-offsets', 'measure-metadata', or no arguments.");

TestStatus();
TestPath();
TestNegotiation();
PacketCodecTests.Run();
TestReparse();
HelperTests.Run();
await TestCreditsAsync();
await ResponseBufferTests.RunAsync();
Console.WriteLine("SMB client offline checks passed");

if (args.Length != 0)
    await TestInteropAsync();

static void TestStatus()
{
    Equal("STATUS_ACCESS_DENIED", SmbStatus.GetName(StatusAccessDenied), "known status name");
    Require(SmbStatus.GetMessage(StatusAccessDenied).Length != 0, "known status text");
    Equal("", SmbStatus.GetMessage(0xDEADBEEF), "unknown status text");

    byte[] body = new byte[32];
    Put16(body, 9);
    body[2] = 2;
    Put32(body.AsSpan(4), 24);
    Put32(body.AsSpan(8), 2);
    body[16] = 1;
    body[17] = 2;
    SmbResponseException exception = DecodeError(StoppedOnSymlink, body);
    Equal(StoppedOnSymlink, exception.Status, "error status");
    Equal(2, exception.ErrorData.Count, "error context count");
    Require(exception.ErrorData[0].Span.SequenceEqual(new byte[] { 1, 2 }), "error context data");
    Require(exception.ErrorData[1].IsEmpty, "empty error context");
}

static void TestPath()
{
    string[] paths = ["", @"\", @"\foo", @"\foo\bar", @"foo\bar", @"foo\bar\", @"foo\bar\\", "foo"];
    string[] bases = ["", "", "foo", "bar", "bar", "bar", "bar", "foo"];
    string[] directories = ["", @"\", @"\", @"\foo", "foo", "foo", "foo", ""];
    for (int i = 0; i < paths.Length; i++)
    {
        Equal(bases[i], SmbPath.Base(paths[i]), "basename");
        Equal(directories[i], SmbPath.Dir(paths[i]), "directory name");
    }
    var separator = SmbPath.IsPathSeparator;
    Func<byte, bool> byteSeparator = SmbPath.IsPathSeparatorByte;
    for (int value = 0; value <= byte.MaxValue; value++)
    {
        Equal(value == 0x5c, byteSeparator((byte)value), "SMB byte separator");
        Equal(byteSeparator((byte)value), separator((char)value), "SMB character separator");
    }
    Equal(@"dir\file", SmbPath.Normalize("././dir/file"), "path normalization");
    Equal("", SmbPath.Normalize("."), "current-directory normalization");
    Equal(".", SmbPath.NormalizePattern("."), "dot pattern");
    SmbPath.ValidateMount(@"\\127.0.0.1\share");
    SmbPath.ValidateMount(@"\\[0:0:0:0:0:0:0:1]\share");
}

static void TestNegotiation()
{
    var n = new Negotiator
    {
        RequireMessageSigning = true,
        ClientGuid = Guid.Parse("33221100-5544-7766-8899-aabbccddeeff")
    };
    byte[] packet = n.CreateRequest(SmbDialect.Smb302);
    Equal("24000100020000004400000000112233445566778899AABBCCDDEEFF00000000000000000203",
        Convert.ToHexString(packet.Body()), "SMB 3.0.2 negotiate body");
    packet = n.CreateRequest(SmbDialect.Default);
    ReadOnlySpan<byte> body = packet.Body();
    Equal((ushort)5, U16(body[2..]), "default dialect count");
    Equal("11030203000310020202", Convert.ToHexString(body[36..46]), "default dialect order");
    Equal(112U, U32(body[28..]), "negotiate context offset");
    Equal((ushort)2, U16(body[32..]), "negotiate context count");
    Equal("0100260000000000010020000100", Convert.ToHexString(body[48..62]), "preauth integrity context");
    Equal("0200060000000000020002000100", Convert.ToHexString(body[96..]), "encryption context");
}

static void TestReparse()
{
    const string target = @"nested\file.txt";
    byte[] bytes = Smb.Client.ClientFileWire.EncodeSymlink(target, target, true);
    Equal(target, Smb.Client.ClientFileWire.DecodeSymlink(bytes), "symlink reparse roundtrip");
}

static async Task TestCreditsAsync()
{
    var credits = new CreditAccount(16);
    Equal((ushort)15, credits.InitialSessionSetupRequest(), "initial credits to request before negotiation grants");
    Equal((ushort)1, await credits.LoanAsync(131072, CapLargeMTU, default), "initial loan");
    using var canceled = new CancellationTokenSource();
    ValueTask<ushort> waiting = credits.LoanAsync(26, CapLargeMTU, canceled.Token);
    Require(!waiting.IsCompleted, "loan waits for an empty balance");
    canceled.Cancel();
    await ThrowsAsync<OperationCanceledException>(() => waiting.AsTask(), "cancel a credit wait");
    credits.Grant(4, 7);
    Equal((ushort)4, credits.Request(1), "ungranted credits are requested again");
    Equal((ushort)2, await credits.LoanAsync(65537, CapLargeMTU, default), "multiple credits for a large payload");
    Equal((ushort)1, await credits.LoanAsync(65537, 0, default), "one credit for a legacy dialect");
}

static async Task TestInteropAsync()
{
    string host = Required("SMB_CLIENT_HOST");
    int port = int.Parse(Required("SMB_CLIENT_PORT"));
    string user = Required("SMB_CLIENT_USER");
    string password = Required("SMB_CLIENT_PASSWORD");
    string domain = Environment.GetEnvironmentVariable("SMB_CLIENT_DOMAIN") ?? "";
    string shareName = Required("SMB_CLIENT_SHARE");
    string? readOnlyShare = Environment.GetEnvironmentVariable("SMB_CLIENT_READONLY_SHARE");
    string? profile = Environment.GetEnvironmentVariable("SMB_CLIENT_PROFILE");
    bool pinnedServer = profile is "pinned-go" or "pinned-csharp";
    bool sambaSigning = profile == "samba-signing";
    ushort maxCredits = ushort.Parse(Environment.GetEnvironmentVariable("SMB_CLIENT_MAX_CREDITS") ?? "0");
    string? configuredDialects = Environment.GetEnvironmentVariable("SMB_CLIENT_DIALECTS");
    SmbDialect[] dialects = (configuredDialects ?? "Default")
        .Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
        .Select(Enum.Parse<SmbDialect>).ToArray();
    using var initiator = new NtlmInitiator(user, password, domain);

    foreach (SmbDialect dialect in dialects)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        CancellationToken token = timeout.Token;
        var dialer = new Dialer
        {
            Initiator = initiator,
            MaxCreditBalance = maxCredits,
            Negotiator = new Negotiator
            {
                SpecifiedDialect = dialect,
                RequireMessageSigning = sambaSigning || Environment.GetEnvironmentVariable("SMB_CLIENT_SIGNING") == "1"
            }
        };
        await using SmbSession session = await dialer.ConnectAsync(host, port, token);
        if (dialect != SmbDialect.Default)
            Equal(dialect, session.Dialect, "negotiated dialect");
        await using SmbShare share = await session.MountAsync(shareName, token);
        Console.WriteLine($"SMB dialect={session.Dialect} signing-required={session.RequiresSigning} encrypted={share.IsEncrypted} cipher={session.Cipher}");
        if (Environment.GetEnvironmentVariable("SMB_CLIENT_ENCRYPTION") == "1")
            Require(share.IsEncrypted, "encryption was not negotiated");

        if (sambaSigning)
        {
            await TestSambaSigningAsync(share, token);
            await share.UnmountAsync(token);
            await session.LogoffAsync(token);
            Console.WriteLine($"SMB {session.Dialect} signing checks passed");
            continue;
        }

        string fileName = $"smb-client-{Guid.NewGuid():N}.dat";
        byte[] data = new byte[2 * 1024 * 1024 + 37];
        new Random(19).NextBytes(data);
        try
        {
            await using (SmbFile file = await share.CreateAsync(fileName, token))
            {
                await file.WriteAsync(data, token);
                Equal((long)data.Length, file.Position, "write position");
                var slices = Enumerable.Range(0, 8).Select(async i =>
                {
                    int offset = i * 66000;
                    var segment = new byte[70000];
                    int count = await file.ReadAtAsync(segment, offset, token);
                    Equal(segment.Length, count, "parallel random access size");
                    Require(data.AsSpan(offset, count).SequenceEqual(segment), "parallel random access data");
                });
                await Task.WhenAll(slices);
                Equal((long)data.Length, file.Position, "random access preserves write position");
                Equal(0L, await file.SeekAsync(0, SeekOrigin.Begin, token), "seek to beginning");
                if (pinnedServer)
                {
                    SmbPathException error = await ThrowsAsync<SmbPathException>(
                        () => file.StatAsync(token), "pinned server FILE_ALL_INFORMATION");
                    Equal("invalid response error: broken query info response format",
                        error.InnerException?.Message, "pinned server FILE_ALL_INFORMATION error");
                }
                else
                {
                    Equal((long)data.Length, (await file.StatAsync(token)).Size, "open file size");
                }
                await file.FlushAsync(token);
            }
            Equal((long)data.Length, (await share.StatAsync(fileName, token)).Size, "file size");
            byte[] uploaded = await share.ReadFileAsync(fileName, token);
            Require(data.AsSpan().SequenceEqual(uploaded), "large file contents");
            await share.TruncateAsync(fileName, 257, token);
            Equal(257L, (await share.StatAsync(fileName, token)).Size, "truncated size");
            await share.WriteFileAsync(fileName, data, cancellationToken: token);

            using var canceled = new CancellationTokenSource();
            canceled.Cancel();
            SmbPathException cancellation = await ThrowsAsync<SmbPathException>(
                () => share.WithContext(canceled.Token).OpenAsync(fileName), "share cancellation");
            Require(SmbShare.CausedBy<SmbContextException>(cancellation), "cancellation cause");
            if (readOnlyShare is not null)
            {
                await using SmbShare readOnly = await session.MountAsync(readOnlyShare, token);
                SmbPathException exception = await ThrowsAsync<SmbPathException>(
                    () => readOnly.WriteFileAsync(fileName, data, cancellationToken: token), "write to read-only share");
                Require(SmbShare.CausedBy<UnauthorizedAccessException>(exception), "read-only status");
            }
            if (!pinnedServer)
            {
                await using (SmbFile file = await share.OpenFileAsync(fileName,
                    SmbOpenFlags.WriteOnly | SmbOpenFlags.Append, cancellationToken: token))
                {
                    Equal(6, await file.WriteStringAsync("append", token), "append byte count");
                }
                Equal((long)data.Length + 6, (await share.StatAsync(fileName, token)).Size, "appended size");
                await share.TruncateAsync(fileName, data.Length, token);
                await using SmbFile readable = await share.OpenAsync(fileName, token);
                Equal(fileName, readable.Name, "open file name");
                Equal((long)data.Length - 3, await readable.SeekAsync(-3, SeekOrigin.End, token), "seek from end");
                var tail = new byte[10];
                Equal(3, await readable.ReadAsync(tail, token), "sequential short read at EOF");
                Require(tail.AsSpan(0, 3).SequenceEqual(data.AsSpan(data.Length - 3)), "sequential read at EOF");
                Equal(0, await readable.ReadAtAsync(tail, data.Length, token), "positional EOF");
            }
            if (profile == "samba")
            {
                await TestSambaShareAsync(share, fileName, data, token);
                await TestSambaSymlinkAsync(share, fileName, data, session.Dialect, token);
                await TestSambaErrorsAsync(share, fileName, token);
                await HelperTests.RunInteropAsync(session, share, shareName, token);
            }
            else if (profile == "pinned-go")
            {
                await HelperTests.CheckShareNamesAsync(session, token);
            }
            else if (profile == "pinned-csharp")
            {
                await HelperTests.CheckShareNamesAsync(session, token, readOnlyShare is null ? ["IPC$", shareName] :
                    ["IPC$", shareName, readOnlyShare]);
            }
        }
        finally
        {
            await share.RemoveAllAsync(fileName, token);
        }

        await share.UnmountAsync(token);
        if (profile == "pinned-go")
        {
            SmbInvalidResponseException error = await ThrowsAsync<SmbInvalidResponseException>(
                () => session.LogoffAsync(token), "pinned Go logoff signing");
            Equal("invalid response error: unverified packet returned", error.Message, "pinned Go logoff error");
        }
        else
        {
            await session.LogoffAsync(token);
        }
        Console.WriteLine($"SMB {session.Dialect} interop passed");
    }
}

static async Task TestSambaSigningAsync(SmbShare share, CancellationToken token)
{
    string name = "smb-sign-" + Guid.NewGuid().ToString("N");
    const uint sharingViolation = 0xC0000043;
    SmbFile file = await share.CreateAsync(name, token);
    try
    {
        await file.WriteStringAsync("signed", token);
        Equal(6L, (await file.StatAsync(token)).Size, "signed file metadata");
        byte[] data = new byte[6];
        Equal(6, await file.ReadAtAsync(data, 0, token), "signed file read");
        Equal("signed", Encoding.UTF8.GetString(data), "signed file data");
        try
        {
            await file.FlushAsync(token);
        }
        catch (SmbPathException error) when (error is
            { Operation: "sync", InnerException: SmbInvalidResponseException { Message: "invalid response error: signing required" } })
        {
            // Samba can finish FLUSH before issuing an unsigned interim reply.
        }
    }
    finally
    {
        await file.TryCloseAsync();
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                await share.RemoveAsync(name, token);
                break;
            }
            catch (SmbPathException exception) when (attempt < 8 &&
                exception.InnerException is SmbResponseException response && response.Status == sharingViolation)
            {
                await Task.Delay(20, token);
            }
        }
    }
}

static async Task TestSambaShareAsync(SmbShare share, string original, byte[] data, CancellationToken token)
{
    string root = "smb-dir-" + Guid.NewGuid().ToString("N");
    string path = root + @"\inner";
    string copied = path + @"\α-📄.dat";
    string renamed = path + @"\renamed.dat";
    try
    {
        await share.CreateDirectoryAllAsync(path, cancellationToken: token);
        Require((await share.StatAsync(path, token)).IsDirectory, "nested directory exists");
        Require((await share.StatFileSystemAsync(path, token)).BlockSize > 0, "filesystem block size");
        await using (SmbFile directory = await share.OpenAsync(path, token))
        {
            Equal(0, (await directory.ReadDirectoryAsync(-1, token)).Count, "empty directory");
            await ThrowsAsync<EndOfStreamException>(() => directory.ReadDirectoryNamesAsync(1, token), "directory EOF");
        }
        await using (SmbFile source = await share.OpenAsync(original, token))
        await using (SmbFile destination = await share.CreateAsync(copied, token))
        {
            Equal((long)data.Length, await source.WriteToAsync(destination, token), "server-side copy length");
        }

        IReadOnlyList<SmbFileStat> entries = await share.ReadDirectoryAsync(path, token);
        Require(entries.Any(entry => entry.Name == "α-📄.dat"), "directory entry preserves Unicode");
        IReadOnlyList<string> names = await share.DirFS(path).GlobAsync("α-*.dat", token);
        Require(names.SequenceEqual(new[] { "α-📄.dat" }), "rooted glob result");
        byte[] contents = await share.DirFS(path).ReadFileAsync("α-📄.dat", token);
        Require(data.AsSpan().SequenceEqual(contents), "copied bytes");
        await share.RenameAsync(copied, renamed, token);

        DateTimeOffset time = DateTimeOffset.UtcNow.AddDays(-1);
        await share.SetTimesAsync(renamed, time, time, token);
        DateTimeOffset modified = (await share.StatAsync(renamed, token)).LastWriteTime;
        Require((modified - time).Duration() < TimeSpan.FromSeconds(1), "modified time");

        await using (SmbFile file = await share.OpenFileAsync(renamed, FileMode.Open, FileAccess.ReadWrite,
            cancellationToken: token))
        {
            Equal(SmbShare.DefaultFileMode, (await file.StatAsync(token)).Mode, "writable file mode");
            await file.ChmodAsync(UnixFileMode.UserRead, token);
            const UnixFileMode readOnly = UnixFileMode.UserRead | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
            Equal(readOnly, (await file.StatAsync(token)).Mode, "read-only file mode");
        }
        Require((await share.StatAsync(renamed, token)).FileAttributes.HasFlag(FileAttributes.ReadOnly),
            "read-only metadata");
        await share.RemoveAsync(renamed, token);
        await ThrowsAsync<SmbPathException>(() => share.StatAsync(renamed, token), "removed file is absent");
    }
    finally
    {
        await share.RemoveAllAsync(root, token);
    }
}

static async Task TestSambaErrorsAsync(SmbShare share, string fileName, CancellationToken token)
{
    SmbPathException collision = await ThrowsAsync<SmbPathException>(() => share.OpenFileAsync(fileName,
        SmbOpenFlags.Create | SmbOpenFlags.Exclusive, cancellationToken: token), "exclusive create collision");
    Require(collision is { Operation: "open", InnerException: SmbAlreadyExistsException { Status: StatusObjectNameCollision } },
        "exclusive create error");
    string name = fileName + ".readonly";
    SmbPathException missing = await ThrowsAsync<SmbPathException>(() => share.OpenAsync(name, token), "missing file");
    Require(missing is { Operation: "open", InnerException: FileNotFoundException }, "missing file error");
    try
    {
        await share.WriteFileAsync(name, new byte[] { 1 }, UnixFileMode.UserRead, token);
        SmbPathException denied = await ThrowsAsync<SmbPathException>(() => share.WriteFileAsync(name,
            new byte[] { 2 }, UnixFileMode.UserRead, token), "overwrite a read-only file");
        Require(denied.InnerException is UnauthorizedAccessException, "read-only file error");
    }
    finally
    {
        await share.RemoveAllAsync(name, token);
    }

    using var deadline = new SmbDeadline(DateTimeOffset.UnixEpoch);
    SmbPathException expired = await ThrowsAsync<SmbPathException>(() => share.WithDeadline(deadline).CreateAsync(fileName),
        "expired create deadline");
    Require(expired is { Operation: "open", InnerException: SmbContextException { IsTimeout: true } }, "create timeout");
}

static async Task TestSambaSymlinkAsync(SmbShare share, string original, byte[] data, SmbDialect dialect,
    CancellationToken token)
{
    await CheckLinkAsync(original, data, false);
    if (dialect == SmbDialect.Smb311)
    {
        string evenLengthTarget = original + "x";
        byte[] shortData = [1, 2, 3];
        await share.WriteFileAsync(evenLengthTarget, shortData, cancellationToken: token);
        try
        {
            await CheckLinkAsync(evenLengthTarget, shortData, true);
        }
        finally
        {
            await share.RemoveAsync(evenLengthTarget, token);
        }
    }

    async Task CheckLinkAsync(string target, byte[] expected, bool unpaddedContext)
    {
        string linkName = "smb-link-" + Guid.NewGuid().ToString("N");
        await share.CreateSymbolicLinkAsync(target, linkName, token);
        try
        {
            Require((await share.LstatAsync(linkName, token)).IsSymbolicLink, "symlink metadata");
            Equal(target, await share.ReadLinkAsync(linkName, token), "symlink target");
            if (unpaddedContext)
            {
                SmbPathException error = await ThrowsAsync<SmbPathException>(
                    () => share.ReadFileAsync(linkName, token), "reference SMB 3.1.1 symbolic link error context");
                Equal("invalid response error: broken error context response format",
                    error.InnerException?.Message, "symbolic link error context parser");
            }
            else
            {
                byte[] result = await share.ReadFileAsync(linkName, token);
                Require(result.AsSpan().SequenceEqual(expected), "follow root-level symbolic link");
            }
        }
        finally
        {
            await share.RemoveAsync(linkName, token);
        }
    }
}

static string Required(string name) => Environment.GetEnvironmentVariable(name)
    ?? throw new ArgumentException($"Set {name} before running the SMB fixture.");

static async Task<T> ThrowsAsync<T>(Func<Task> action, string description) where T : Exception
{
    try
    {
        await action();
    }
    catch (T error)
    {
        return error;
    }
    throw new InvalidOperationException($"{description}: expected {typeof(T).Name}");
}

static void Equal<T>(T expected, T actual, string description)
{
    if (!EqualityComparer<T>.Default.Equals(expected, actual))
        throw new InvalidOperationException($"{description}: expected {expected}, got {actual}");
}

static void Require(bool condition, string description)
{
    if (!condition)
        throw new InvalidOperationException(description);
}
