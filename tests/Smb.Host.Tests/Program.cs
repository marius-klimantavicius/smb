using Smb.Authentication;
using Smb.Host;
using Smb.Server.Vfs;

TestSparseFiles();
TestNestedRename();
TestBytePatterns();
TestInvalidSurrogatePatterns();
TestEnumerationTiming();
await TestPausedEnumerationAsync();
await MemoryTimestamps.RunAsync();
await TestFileCredentialsAsync();
Console.WriteLine("Passed SMB host example tests.");

static void TestSparseFiles()
{
    var backend = new MemoryBackend();
    var handle = Open(backend, "sparse.bin", CreateDisposition.Create);
    const int pageSize = 4 * 1024;
    const long offset = (64L << 20) + pageSize - 2;
    Check(handle.Write(0, [7, 8]) == 2, "write initial bytes");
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

static void TestNestedRename()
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

static void TestBytePatterns()
{
    var backend = new MemoryBackend();
    var root = Open(backend, "", CreateDisposition.Open);
    string[] expected = ["A", "a", "ab", "e\u0301", "é", "\ud7ff", "\ue000", "\ufffd", "\ufffe",
        "\U00010000", "\U00010001", "\U0010ffff"];
    foreach (string name in expected.Reverse())
        Open(backend, name, CreateDisposition.Create);

    Check(root.Enumerate("").Select(entry => entry.Name).SequenceEqual(expected), "UTF-8 byte ordering and empty pattern");
    Check(root.Enumerate("*").Select(entry => entry.Name).SequenceEqual(expected), "UTF-8 byte ordering and star pattern");
    Check(root.Enumerate("?").Select(entry => entry.Name).SequenceEqual(["A", "a"]), "question mark consumes one byte");
    Check(root.Enumerate("??").Select(entry => entry.Name).SequenceEqual(["ab", "é"]), "two-byte names");
    Check(root.Enumerate("???").Select(entry => entry.Name).SequenceEqual(["e\u0301", "\ud7ff", "\ue000", "\ufffd", "\ufffe"]),
        "three-byte names");
    Check(root.Enumerate("????").Select(entry => entry.Name).SequenceEqual(expected[9..]), "four-byte names");
    Check(root.Enumerate("é").Single().Name == "é", "literal match distinguishes canonically equivalent names");
    Check(root.Enumerate("a*").Select(entry => entry.Name).SequenceEqual(["a", "ab"]), "case-sensitive wildcard");
}

static void TestInvalidSurrogatePatterns()
{
    var backend = new MemoryBackend();
    var root = Open(backend, "", CreateDisposition.Open);
    string[] expected = ["\ue000", "\ud800", "\udc00", "\ufffd", "\ud800x", "\ud800\ud800", "\ufffe",
        "\U00010000", "\U00010001"];
    foreach (string name in expected.Reverse())
        Open(backend, name, CreateDisposition.Create);

    var filtered = root.Enumerate("**").Select(entry => entry.Name).ToArray();
    Check(filtered.Order(StringComparer.Ordinal).SequenceEqual(expected.Order(StringComparer.Ordinal)),
        "bytewise glob sees every original name");
    Check(filtered.Select(ConvertToUtf8Hex).SequenceEqual(expected.Select(ConvertToUtf8Hex)),
        "replacement characters sort at U+FFFD");
    foreach (string pattern in new[] { "", "*" })
        Check(root.Enumerate(pattern).Select(entry => entry.Name).SequenceEqual(filtered),
            "unfiltered order matches byte order, including equal replacement encodings");
    Check(root.Enumerate("\udfff").Select(entry => entry.Name).Order(StringComparer.Ordinal)
            .SequenceEqual(expected[1..4].Order(StringComparer.Ordinal)),
        "invalid surrogate in a literal pattern matches replacement bytes");

    static string ConvertToUtf8Hex(string name) => Convert.ToHexString(System.Text.Encoding.UTF8.GetBytes(name));
}

static void TestEnumerationTiming()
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

static async Task TestPausedEnumerationAsync()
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
    int firstThread = Environment.CurrentManagedThreadId;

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
    byte[] data = new byte[2];
    Check(file.Read(0, data, deadline.Token) == data.Length && data[0] == 1 && data[1] == 2,
        "read the completed write after early disposal");
    Check(entries.Select(entry => (entry.Name, entry.Size)).SequenceEqual([("a", 0L), ("b", 2L), ("c", 0L)]),
        "fresh iteration after early disposal sees the completed write");
}

static async Task TestFileCredentialsAsync()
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
        ReadOnlyMemory<byte>? key = await credentials.LookupNtOwfV2Async(domain, user, default);
        Check(key is { } actual && actual.Span.SequenceEqual(NtlmServer.ComputeResponseKey(password, configuredUser, configuredDomain)),
            $"first credential for {domain}/{user}");
    }
}

static IHandle Open(MemoryBackend backend, string path, CreateDisposition disposition, bool createDir = false) =>
    backend.Open(new OpenOptions(path, disposition, createDir));

static void ReadEquals(IHandle handle, long offset, params byte[] expected)
{
    byte[] actual = new byte[expected.Length];
    Array.Fill(actual, (byte)0xff);
    Check(handle.Read(offset, actual) == actual.Length && actual.SequenceEqual(expected), $"read at {offset}");
}

static void Check(bool condition, string description)
{
    if (!condition)
        throw new InvalidOperationException(description);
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
    throw new InvalidOperationException($"Expected {typeof(T).Name}.");
}
