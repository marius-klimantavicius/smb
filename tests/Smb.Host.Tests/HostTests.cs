using Smb.Authentication;
using Smb.Host;
using Smb.Server.Vfs;

public sealed class HostTests
{
    [Fact]
    public static void TestFlags()
    {
        var settings = Parse("-addr", "unused", "--addr=127.0.0.1:0", "-dir=files=2026", "--share", "reports=2026",
            "-domain", "WORKGROUP", "--domain=", "--spn", "", "--server-name", "--help", "-user", "--");
        Check(settings.GetValue("addr") == "127.0.0.1:0", "last address flag wins");
        Check(settings.GetValue("dir") == "files=2026" && settings.GetValue("share") == "reports=2026",
            "equals signs in attached and separate string values");
        Check(settings.GetValue("domain") == "" && settings.GetValue("spn") == "", "empty string values");
        Check(settings.GetValue("server-name") == "--help" && settings.GetValue("user") == "--",
            "string flags consume a following help flag or terminator as their value");

        foreach (var value in new[] { "1", "t", "T", "true", "True", "TRUE" })
            Check(Parse($"--no-pac={value}").IsEnabled("no-pac"), $"accept boolean true spelling {value}");
        foreach (var value in new[] { "0", "f", "F", "false", "False", "FALSE" })
            Check(!Parse("-no-pac", $"--no-pac={value}").IsEnabled("no-pac"), $"last boolean flag wins with {value}");
        Check(Parse("--require-signing=false", "-require-signing").IsEnabled("require-signing"), "bare boolean sets true");
        Check(!Parse().IsEnabled("require-encryption"), "omitted boolean defaults to false");

        foreach (var terminator in new[] { "--", "-", "", "addr" })
        {
            settings = Parse("-share=before", terminator, "--help", "--unknown", "--share=after");
            Check(settings.GetValue("share") == "before", "ignore leftovers after a terminator or positional argument");
        }
        settings = Parse("--require-signing", "false", "--require-encryption");
        Check(settings.IsEnabled("require-signing") && !settings.IsEnabled("require-encryption"),
            "a separate boolean value stops parsing as a positional argument");

        foreach (var help in new[] { "-h", "--h", "-help", "--help", "--help=ignored" })
            Check(HostOptions.Parse(["-share=before", help, "--unknown"]) is null, $"recognize {help} while parsing");

        FlagError("bad flag syntax: ---help", "---help");
        FlagError("bad flag syntax: --=addr", "--=addr");
        FlagError("flag provided but not defined: -unknown", "--unknown=value", "--help");
        FlagError("flag needs an argument: -addr", "-addr");
        FlagError("invalid boolean value \"tRuE\" for -no-pac: parse error", "--no-pac=tRuE", "--help");
        FlagError("invalid boolean value \"\" for -require-encryption: parse error", "--require-encryption=");
        FlagError("invalid boolean value \"Café<&>\\\"\\a\" for -no-pac: parse error", "--no-pac=Café<&>\"\a");

        static HostOptions Parse(params string[] args) =>
            HostOptions.Parse(args) ?? throw new InvalidOperationException("Unexpected help while parsing flags.");

        static void FlagError(string message, params string[] args)
        {
            try
            {
                HostOptions.Parse(args);
            }
            catch (ArgumentException error) when (error.Message == message)
            {
                return;
            }
            throw new InvalidOperationException($"Expected flag error: {message}");
        }
    }

    [Fact]
    public static void TestSparseFiles()
    {
        var backend = new MemoryBackend();
        var handle = Open(backend, "sparse.bin", CreateDisposition.Create);
        const int pageSize = 4 * 1024;
        const long offset = (64L << 20) + pageSize - 2;
        Check(handle.Write(0, [7, 8]) == 2, "write initial bytes");
        var reader = (IReadResultHandle)handle;
        byte[] destination = [99, 99];
        Check(reader.ReadWithResult(1, destination) == new HandleReadResult(1, false)
            && destination.AsSpan().SequenceEqual(new byte[] { 8, 99 }), "short memory read preserves the buffer tail");
        foreach (var position in new long[] { 2, 3 })
            Check(reader.ReadWithResult(position, destination) == new HandleReadResult(0, false)
                && destination.AsSpan().SequenceEqual(new byte[] { 8, 99 }), "empty memory read at or past file end");
        Check(reader.ReadWithResult(0, Span<byte>.Empty) == new HandleReadResult(0, false), "zero-length memory read");
        Check(handle.Write(offset, [1, 2, 3, 4]) == 4, "write over 64 MiB and straddle a page");
        Check(handle.Stat().Size == offset + 4, "sparse file size");
        ReadEquals(handle, 0, 7, 8, 0, 0);
        ReadEquals(handle, offset - 3, 0, 0, 0, 1, 2, 3, 4);
        Check(handle.Read(offset + 4, new byte[1]) == 0, "EOF");

        var setInfo = (ISetInfoer)handle;
        var time = DateTimeOffset.FromUnixTimeSeconds(77);
        setInfo.SetInfo(new SetInfoRequest { EndOfFile = offset + 1, LastWriteTime = time });
        var stat = handle.Stat();
        Check(stat.Size == offset + 1, "truncate");
        Check(stat.CreationTime == time && stat.LastAccess == time && stat.LastWrite == time && stat.ChangeTime == time,
            "all timestamps derive from the last write time");
        setInfo.SetInfo(new SetInfoRequest { EndOfFile = offset + 4 });
        Check(handle.Stat().Size == offset + 1, "Go set-info keeps the existing size on growth requests");
        handle.Write(offset + 4, [9]);
        ReadEquals(handle, offset, 1, 0, 0, 0, 9);

        const long farOffset = (1L << 33) + 1;
        handle.Write(farOffset, [5]);
        Check(handle.Stat().Size == farOffset + 1, "64-bit logical file size");
        ReadEquals(handle, farOffset - 2, 0, 0, 5);
        Open(backend, "sparse.bin", CreateDisposition.Overwrite);
        Check(handle.Stat().Size == 0, "overwrite truncates existing handles");
        handle.Write(farOffset, [4]);
        ReadEquals(handle, 0, 0, 0, 0, 0);
        ReadEquals(handle, farOffset - 1, 0, 4);
    }

    [Fact]
    public static void TestNestedRename()
    {
        var backend = new MemoryBackend();
        var first = Open(backend, "first", CreateDisposition.OpenIf, createDir: true);
        Open(backend, "second", CreateDisposition.OpenIf, createDir: true);
        var handle = Open(backend, "first/before", CreateDisposition.Create);
        handle.Write(0, [1]);
        var rootFile = Open(backend, "before", CreateDisposition.Create);
        rootFile.Write(0, [8]);
        var dest = Open(backend, "second/after", CreateDisposition.Create);
        dest.Write(0, [7]);

        ((IRenamer)handle).Rename("second/after", replaceIfExists: false);
        var alias = Open(backend, "first/before", CreateDisposition.Open);
        var renamed = Open(backend, "second/after", CreateDisposition.Open);
        ReadEquals(dest, 0, 7);
        ReadEquals(renamed, 0, 1);
        ReadEquals(Open(backend, "before", CreateDisposition.Open), 0, 8);
        alias.Write(0, [2]);
        ReadEquals(renamed, 0, 2);
        Open(backend, "first/az", CreateDisposition.Create);
        Check(first.Enumerate("before").Single().Name == "after", "match old key and report current node name");
        Check(first.Enumerate("*").Select(entry => entry.Name).SequenceEqual(["az", "after"]),
            "sort by original directory key and report current node name");
        ((IRenamer)renamed).Rename("at-root", replaceIfExists: false);
        ((IRenamer)renamed).Rename("final", replaceIfExists: false);
        Throws<FileNotFoundException>(() => Open(backend, "at-root", CreateDisposition.Open));
        ReadEquals(Open(backend, "final", CreateDisposition.Open), 0, 2);
        backend.Remove("first/before");
        Check(first.Enumerate("*").Single().Name == "az", "remove old alias");
        ReadEquals(Open(backend, "second/after", CreateDisposition.Open), 0, 2);
    }

    [Fact]
    public static void TestBytePatterns()
    {
        var backend = new MemoryBackend();
        var root = Open(backend, "", CreateDisposition.Open);
        string[] expected = ["A", "a", "ab", "e\u0301", "é", "\ud7ff", "\ue000", "\ufffd", "\ufffe",
            "\U00010000", "\U00010001", "\U0010ffff"];
        foreach (var name in expected.Reverse())
            Open(backend, name, CreateDisposition.Create);

        Check(root.Enumerate("").Select(entry => entry.Name).SequenceEqual(expected), "UTF-8 byte ordering and empty pattern");
        Check(root.Enumerate("*").Select(entry => entry.Name).SequenceEqual(expected), "UTF-8 byte ordering and star pattern");
        Check(root.Enumerate("?").Select(entry => entry.Name).SequenceEqual(["A", "a"]), "question mark consumes one byte");
        Check(root.Enumerate("??").Select(entry => entry.Name).SequenceEqual(["ab", "é"]), "two-byte names");
        Check(root.Enumerate("???").Select(entry => entry.Name).SequenceEqual(["e\u0301", "\ud7ff", "\ue000", "\ufffd", "\ufffe"]),
            "three-byte names");
        Check(root.Enumerate("????").Select(entry => entry.Name).SequenceEqual(expected[9..]), "four-byte names");
        Check(root.Enumerate("é").Single().Name == "é", "literal match distinguishes canonically equivalent names");
        byte[] bytePattern = [0xc3, (byte)'?'];
        var byteListing = root.EnumerateBytes(bytePattern);
        bytePattern[0] = (byte)'z';
        Check(byteListing.Single().Name == "é", "byte literal and wildcard match the two bytes of the name");
        Check(root.Enumerate("a*").Select(entry => entry.Name).SequenceEqual(["a", "ab"]), "case-sensitive wildcard");
    }

    [Fact]
    public static void TestInvalidSurrogatePatterns()
    {
        var backend = new MemoryBackend();
        var root = Open(backend, "", CreateDisposition.Open);
        string[] expected = ["\ue000", "\ud800", "\udc00", "\ufffd", "\ud800x", "\ud800\ud800", "\ufffe",
            "\U00010000", "\U00010001"];
        foreach (var name in expected.Reverse())
            Open(backend, name, CreateDisposition.Create);

        var filtered = root.Enumerate("**").Select(entry => entry.Name).ToArray();
        Check(filtered.Order(StringComparer.Ordinal).SequenceEqual(expected.Order(StringComparer.Ordinal)),
            "bytewise glob sees every original name");
        Check(filtered.Select(ConvertToUtf8Hex).SequenceEqual(expected.Select(ConvertToUtf8Hex)),
            "replacement characters sort at U+FFFD");
        foreach (var pattern in new[] { "", "*" })
            Check(root.Enumerate(pattern).Select(entry => entry.Name).SequenceEqual(filtered),
                "unfiltered order matches byte order, including equal replacement encodings");
        Check(root.Enumerate("\udfff").Select(entry => entry.Name).Order(StringComparer.Ordinal)
                .SequenceEqual(expected[1..4].Order(StringComparer.Ordinal)),
            "invalid surrogate in a literal pattern matches replacement bytes");

        static string ConvertToUtf8Hex(string name) => Convert.ToHexString(System.Text.Encoding.UTF8.GetBytes(name));
    }

    [Fact]
    public static void TestEnumerationTiming()
    {
        var backend = new MemoryBackend();
        var root = Open(backend, "", CreateDisposition.Open);
        var entries = root.Enumerate("*");
        var emptyPatternEntries = root.Enumerate("");
        using (var iterator = entries.GetEnumerator())
        {
            Open(backend, "\ue000", CreateDisposition.Create);
            Open(backend, "\U00010000", CreateDisposition.Create).Write(0, [1]);
            Check(iterator.MoveNext() && iterator.Current.Name == "\ue000", "enumeration sees files created before the first move");
            Check(iterator.MoveNext() && iterator.Current.Name == "\U00010000" && iterator.Current.Size == 1,
                "first iteration sees written data");
            Check(!iterator.MoveNext(), "first iteration reached the end");
        }

        (string Name, long Size)[] initial = [("\ue000", 0L), ("\U00010000", 1L)];
        Check(emptyPatternEntries.Select(entry => (entry.Name, entry.Size)).SequenceEqual(initial),
            "empty pattern sees the initial files");

        backend.Remove("\ue000");
        var renamed = Open(backend, "\U00010000", CreateDisposition.Open);
        ((IRenamer)renamed).Rename("\U00010002", replaceIfExists: false);
        renamed.Write(1, [2]);
        Open(backend, "\ufffd", CreateDisposition.Create);
        Open(backend, "\U00010001", CreateDisposition.Create);
        (string Name, long Size)[] updated = [("\ufffd", 0L), ("\U00010001", 0L), ("\U00010002", 2L)];
        foreach (var sequence in new[] { entries, emptyPatternEntries })
            Check(sequence.Select(entry => (entry.Name, entry.Size)).SequenceEqual(updated),
                "reusing the enumerable sees current names and metadata");
    }

    [Fact]
    public static async Task TestPausedEnumerationAsync()
    {
        var backend = new MemoryBackend();
        var root = Open(backend, "", CreateDisposition.Open);
        Open(backend, "a", CreateDisposition.Create);
        var file = Open(backend, "b", CreateDisposition.Create);
        Open(backend, "c", CreateDisposition.Create);
        file.Write(0, [1]);
        var time = DateTimeOffset.FromUnixTimeSeconds(77);
        ((ISetInfoer)file).SetInfo(new SetInfoRequest { LastWriteTime = time });

        var entries = root.Enumerate("*");
        using var iterator = entries.GetEnumerator();
        Check(iterator.MoveNext() && iterator.Current.Name == "a", "start directory iteration");
        var firstThread = Environment.CurrentManagedThreadId;

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var writerStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var writer = Task.Run(() =>
        {
            writerStarted.SetResult();
            Check(file.Write(1, [2], deadline.Token) == 1, "write after disposal");
        });
        await writerStarted.Task.WaitAsync(deadline.Token);

        await Task.Run(() =>
        {
            using var acquisitionTimeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
            Throws<OperationCanceledException>(() => file.Stat(acquisitionTimeout.Token));
            Check(!writer.IsCompleted, "a writer waits while iteration is paused");
            Check(Environment.CurrentManagedThreadId != firstThread, "resume the enumerator on another thread");
            Check(iterator.MoveNext() && iterator.Current.Name == "b" && iterator.Current.Size == 1 && iterator.Current.LastWrite == time,
                "the paused traversal keeps its original metadata");
            iterator.Dispose();
        }).WaitAsync(deadline.Token);

        await writer.WaitAsync(deadline.Token);
        var data = new byte[2];
        Check(file.Read(0, data, deadline.Token) == data.Length && data[0] == 1 && data[1] == 2,
            "read the completed write after early disposal");
        Check(entries.Select(entry => (entry.Name, entry.Size)).SequenceEqual([("a", 0L), ("b", 2L), ("c", 0L)]),
            "fresh iteration after early disposal sees the completed write");
    }

    [Fact]
    public static async Task TestFileCredentialsAsync()
    {
        var credentials = FileCredentials.Parse("""
            [
              {"USERNAME":"guest", "PassWord":"first"},
              {"Domain":"", "UserName":"GUEST", "password":"later"},
              {"DoMaIn":"WORKGROUP", "UsErNaMe":"alice", "PaSsWoRd":"example"},
              {"doMAIN":"workgroup", "username":"ALICE", "password":"override"},
              {"domain":null, "username":"Kelly"}
            ]
            """);

        await CheckKeyAsync("", "GUEST", "first", "guest", "");
        await CheckKeyAsync("workgroup", "ALICE", "example", "alice", "WORKGROUP");
        await CheckKeyAsync("", "KELLY", "", "Kelly", "");
        Check(await credentials.LookupNtOwfV2Async("WORKGROUP", "guest", default) is null, "unconfigured identity");
        Check(await FileCredentials.Parse("null").LookupNtOwfV2Async("", "guest", default) is null,
            "empty credential file");

        async Task CheckKeyAsync(string domain, string user, string password, string configuredUser, string configuredDomain)
        {
            var key = await credentials.LookupNtOwfV2Async(domain, user, default);
            Check(key is { } actual && actual.Span.SequenceEqual(NtlmServer.ComputeResponseKey(password, configuredUser, configuredDomain)),
                $"first credential for {domain}/{user}");
        }
    }

    [Fact]
    public static Task MemoryFileTimes() => MemoryTimestamps.RunAsync();

    [Fact]
    public static Task HostLogging() => Logging.RunAsync();

    private static IHandle Open(MemoryBackend backend, string path, CreateDisposition disposition, bool createDir = false) =>
        backend.Open(new OpenOptions(path, disposition, createDir));

    private static void ReadEquals(IHandle handle, long offset, params byte[] expected)
    {
        var actual = new byte[expected.Length];
        Array.Fill(actual, (byte)0xff);
        Check(handle.Read(offset, actual) == actual.Length && actual.SequenceEqual(expected), $"read at {offset}");
    }

    private static void Check(bool condition, string description)
    {
        if (!condition)
            throw new InvalidOperationException(description);
    }

    private static void Throws<T>(Action action) where T : Exception
    {
        try
        {
            action();
        }
        catch (T)
        {
            return;
        }
        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }
}
