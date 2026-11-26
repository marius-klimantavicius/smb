using Smb.Client;

internal static class HelperTests
{
    internal const string RpcBindAck = "05000C03100000003800000078563412D016D016B6530000000028000100000000000000" +
        "045D888AEB1CC9119FE808002B10486002000000";
    internal const string RpcLevelZeroResult5 = "050002031000000050000000785634123800000000000700" +
        "00000000000000000000020001000000040002000100000008000200" +
        "02000000000000000200000041000000010000000000000005000000";

    internal static void Run()
    {
        (string Pattern, string Name, bool Matches)[] cases =
        [
            ("abc", "abc", true), ("*", "abc", true), ("*c", "abc", true),
            ("a*", "a", true), ("a*", "abc", true), ("a*", @"ab\c", false),
            ("a*/b", @"abc\b", true), ("a*/b", @"a\c\b", false),
            ("a*b*c*d*e*/f", @"axbxcxdxe\f", true), ("a*b*c*d*e*/f", @"axbxcxdxexxx\f", true),
            ("a*b*c*d*e*/f", @"axbxcxdxe\xxx\f", false), ("a*b*c*d*e*/f", @"axbxcxdxexxx\fff", false),
            ("a*b?c*x", "abxbbxdbxebxczzx", true), ("a*b?c*x", "abxbbxdbxebxczzy", false),
            ("ab[c]", "abc", true), ("ab[b-d]", "abc", true), ("ab[e-g]", "abc", false),
            ("ab[^c]", "abc", false), ("ab[^b-d]", "abc", false), ("ab[^e-g]", "abc", true),
            ("a?b", "a☺b", true), ("a?b", "a📄b", true), ("a[^a]b", "a☺b", true),
            ("a???b", "a☺b", false), ("a[^a][^a][^a]b", "a☺b", false),
            ("[a-ζ]*", "α", true), ("*[a-ζ]", "A", false), ("a?b", @"a\b", false),
            ("a*b", @"a\b", false), ("*x", "xxx", true)
        ];
        foreach (var (pattern, name, matches) in cases)
            Equal(matches, SmbPath.Match(pattern, name), $"match {pattern} against {name}");

        (string Pattern, string Name)[] invalid =
        [
            ("[]a]", "]"), ("[-]", "-"), ("[x-]", "x"), ("[x-]", "-"), ("[x-]", "z"),
            ("[-x]", "x"), ("[-x]", "-"), ("[-x]", "a"), ("[a-b-c]", "a"), ("[", "a"),
            ("[^", "a"), ("[^bc", "a"), ("a[", "a"), ("a[", "ab"), ("a[", "x"), ("a/b[", "x")
        ];
        foreach (var (pattern, name) in invalid)
            Throws<SmbBadPatternException>(() => SmbPath.Match(pattern, name), $"invalid pattern {pattern}");

        CheckByteMatching();
        Equal("test.ext", SmbPath.SimplifyPattern("test.ext"), "plain pattern");
        Equal("ab?.ext", SmbPath.SimplifyPattern("ab[0-9].ext"), "range translated for SMB");
        Equal("tes?", SmbPath.SimplifyPattern("tes?"), "single-character wildcard");
        CheckRpc();
    }

    private static void CheckByteMatching()
    {
        bool previous = SmbPath.NormalizePaths;
        try
        {
            foreach (bool normalize in new[] { true, false })
            {
                SmbPath.NormalizePaths = normalize;

                Check([], [], true, "empty inputs");
                Check([0, 0xff, 0x80], [0, 0xff, 0x80], true, "raw literals with NUL");
                Check([0xff], [0xfe], false, "different malformed literals");
                Check([0x80], "\uFFFD"u8, false, "malformed literal against encoded replacement rune");
                Check("\uFFFD"u8, [0x80], false, "replacement literal against malformed byte");
                Check("\uFFFD"u8, "\uFFFD"u8, true, "encoded replacement literal");

                Check("?"u8, [0xff], true, "question mark consumes a malformed byte");
                Check("?"u8, [0xe2, 0x82], false, "question mark consumes only one truncated byte");
                Check("??"u8, [0xe2, 0x82], true, "each byte of truncated UTF-8 is consumed separately");
                Check("??"u8, [0xc0, 0xaf], true, "overlong encoding consumes two wildcards");
                Check("???"u8, [0xed, 0xa0, 0x80], true, "UTF-8 surrogate encoding consumes three wildcards");
                Check("?"u8, "\uFFFD"u8, true, "encoded replacement rune consumes one wildcard");
                Check("?"u8, "\\"u8, false, "question mark stops at the separator");
                Check("?"u8, "/"u8, true, "name retains its forward slash");
                Check("*"u8, [0xff], true, "trailing star matches a malformed byte");
                Check("*"u8, [0xff, (byte)'\\'], false, "trailing star stops at the separator");
                Check([(byte)'*', 0xa9], "é"u8, true, "star retries inside a UTF-8 sequence");
                Check([(byte)'*', 0xa9], [0xc3, (byte)'\\', 0xa9], false, "star cannot retry past a separator");

                Check("[\uFFFD]"u8, [0xff], true, "class reads a malformed byte as U+FFFD");
                Check("[\uFFFD]"u8, "\uFFFD"u8, true, "class accepts a valid U+FFFD pattern and name");
                Check("[^\uFFFD]"u8, [0x80], false, "negated replacement class excludes a malformed byte");
                Check("[\uFFFC-\uFFFE]"u8, [0xe2], true, "class range includes a malformed byte");
                Check("[\uFFFD][\uFFFD]"u8, [0xe2, 0x82], true, "class consumes a single malformed byte");
                Check([(byte)'[', 0xff, (byte)']'], "a"u8, null, "invalid class member");
                Check([(byte)'[', (byte)'a', (byte)'-', 0xe2, 0x82, (byte)']'], "a"u8, null, "invalid range endpoint");
                Check([(byte)'x', (byte)'[', 0xff, (byte)']'], "a"u8, null, "same chunk validates after mismatch");
                Check([(byte)'x', (byte)'*', (byte)'[', 0xff, (byte)']'], "a"u8, false, "unreached chunk skips validation");
                Check([(byte)'x', (byte)'*', (byte)'[', 0xff, (byte)']'], "x"u8, null, "reached chunk validates with empty name");

                Check("./.\\"u8, [], normalize, "leading segments can remove the entire pattern");
                Check("."u8, "."u8, true, "bare dot stays literal");
                Check("[/]"u8, "\\"u8, normalize, "pattern normalization also applies inside classes");
                byte[] pattern = [0xfe, (byte)'.', (byte)'/', (byte)'.', (byte)'\\', 0xff, (byte)'/', 0x80, 0xfe];
                byte[] name = [0xff, (byte)'\\', 0x80];
                Check(pattern.AsSpan(1, 7), name, normalize, "normalize pattern slice around malformed bytes");
                Check(pattern.AsSpan(1, 7), pattern.AsSpan(1, 7), !normalize, "only the pattern is normalized with aliased inputs");
                Equal("FE2E2F2E5CFF2F80FE", Convert.ToHexString(pattern), "caller pattern buffer stays intact");
                Equal("FF5C80", Convert.ToHexString(name), "caller name buffer stays intact");

                var match = SmbPath.Match;
                Equal(true, match("a?b", "a📄b"), "inferred text matcher method group");
                foreach (int length in new[] { 127, 128, 129 })
                {
                    string longName = new('日', length);
                    Equal(true, match(longName, longName), "three-byte UTF-8 names across the stack buffer boundary");
                    Equal(false, match(longName, longName + "x"), "long literal match must consume the whole name");
                }
                Equal(normalize, SmbPath.Match("././dir/file", @"dir\file"), "text pattern normalization");
                Equal(true, SmbPath.Match("\ud800", "\uFFFD"), "text matcher retains UTF-8 replacement fallback");
                Equal("pattern", Throws<ArgumentNullException>(() => SmbPath.Match(default!, default!),
                    "text matcher with default arguments").ParamName, "pattern is checked first");
                Equal("name", Throws<ArgumentNullException>(() => SmbPath.Match("[", null!),
                    "text matcher with null name").ParamName, "null name is checked before syntax");
            }
        }
        finally
        {
            SmbPath.NormalizePaths = previous;
        }

        static void Check(ReadOnlySpan<byte> pattern, ReadOnlySpan<byte> name, bool? expected, string description)
        {
            bool? actual;
            try
            {
                actual = SmbPath.MatchBytes(pattern, name);
            }
            catch (SmbBadPatternException)
            {
                actual = null;
            }
            Equal(expected?.ToString() ?? nameof(SmbBadPatternException),
                actual?.ToString() ?? nameof(SmbBadPatternException), $"{description} (NormalizePaths={SmbPath.NormalizePaths})");
        }
    }

    internal static async Task CheckShareNamesAsync(SmbSession session, CancellationToken token,
        params string[] expected)
    {
        IReadOnlyList<string> names = await session.ListShareNamesAsync(token);
        if (expected.Length == 0)
        {
            Equal(0, names.Count, "pinned server share enumeration");
            return;
        }
        foreach (string shareName in expected)
        {
            if (!names.Contains(shareName, StringComparer.OrdinalIgnoreCase))
                throw new InvalidOperationException($"Expected share {shareName} among {string.Join(", ", names)}");
        }
    }

    internal static async Task RunInteropAsync(SmbSession session, SmbShare share, string shareName,
        CancellationToken token)
    {
        string? readOnlyShare = Environment.GetEnvironmentVariable("SMB_CLIENT_READONLY_SHARE");
        await CheckShareNamesAsync(session, token, readOnlyShare is null ? ["IPC$", shareName] :
            ["IPC$", shareName, readOnlyShare]);

        string root = $"smb-glob-{Guid.NewGuid():N}";
        string[] directories = ["dir3", "dir1", "dir2"];
        try
        {
            await share.CreateDirectoryAsync(root, cancellationToken: token);
            foreach (string directory in directories)
                await share.CreateDirectoryAsync(SmbPath.Join(root, directory), cancellationToken: token);

            foreach (string directory in directories.Prepend(""))
            {
                foreach (string name in new[] { "abc.ext", "ab9.ext", "ab1.ext", "test", "tes" })
                {
                    string file = directory.Length == 0 ? SmbPath.Join(root, name) :
                        SmbPath.Join(root, directory, name);
                    await share.WriteFileAsync(file, new byte[] { 42 }, cancellationToken: token);
                }
            }

            await ExpectMatches("ab[0-9].ext", "ab1.ext", "ab9.ext");
            await ExpectMatches("tes?", "test");
            await ExpectMatches("./tes", "tes");
            await ExpectMatches("dir[0-2]/ab[0-9].ext", @"dir1\ab1.ext", @"dir1\ab9.ext", @"dir2\ab1.ext", @"dir2\ab9.ext");
            await ExpectMatches("*/ab[0-9].ext", @"dir1\ab1.ext", @"dir1\ab9.ext", @"dir2\ab1.ext", @"dir2\ab9.ext",
                @"dir3\ab1.ext", @"dir3\ab9.ext");
            await ExpectMatches("*/abcd");
            await ExpectMatches("missing");
            await ExpectMatches("abc.ext", "abc.ext");
            await ExpectMatches("*", "ab1.ext", "ab9.ext", "abc.ext", "dir1", "dir2", "dir3", "tes", "test");

            SmbDirectoryFileSystem tree = share.DirFS(root);
            Equal(true, (await tree.StatAsync("dir1", token)).IsDirectory, "rooted directory stat");
            Equal("ab1.ext, ab9.ext, abc.ext, tes, test", string.Join(", ",
                (await tree.ReadDirectoryAsync("dir1", token)).Select(static entry => entry.Name)), "rooted directory walk");
            Equal((byte)42, (await tree.ReadFileAsync("dir1/abc.ext", token)).Single(), "rooted nested file");

            string literalRoot = SmbPath.Join(root, "notes[1]");
            string otherRoot = SmbPath.Join(root, "notes1");
            await share.CreateDirectoryAsync(literalRoot, cancellationToken: token);
            await share.WriteFileAsync(SmbPath.Join(literalRoot, "a.txt"), new byte[] { 42 }, cancellationToken: token);

            SmbDirectoryFileSystem fileSystem = share.DirFS(literalRoot);
            Equal(0, (await fileSystem.GlobAsync("*.txt", token)).Count, "root pattern without sibling");
            await share.CreateDirectoryAsync(otherRoot, cancellationToken: token);
            await share.WriteFileAsync(SmbPath.Join(otherRoot, "outside-only.txt"), new byte[] { 13 }, cancellationToken: token);
            Equal(0, (await fileSystem.GlobAsync("*.txt", token)).Count, "root pattern with matching sibling");
            Equal(0, (await fileSystem.GlobAsync("*[-].txt", token)).Count, "delayed syntax check stays within the root");
            Equal("a.txt", (await fileSystem.ReadDirectoryAsync(".", token)).Single().Name, "rooted read directory");
            await using SmbFile rootedFile = await fileSystem.OpenAsync("./a.txt", token);
            Equal(true, rootedFile.CanRead && !rootedFile.CanWrite, "rooted read handle access");
            byte[] data = new byte[2];
            Equal(1, await rootedFile.ReadAsync(data, token), "rooted short read");
            Equal((byte)42, data[0], "rooted file contents");
        }
        finally
        {
            await share.RemoveAllAsync(root, token);
        }

        async Task ExpectMatches(string pattern, params string[] expected)
        {
            IReadOnlyList<string> matches = await share.DirFS(root).GlobAsync(pattern, token);
            Equal(string.Join(", ", expected), string.Join(", ", matches), $"glob {pattern}");
            matches = await share.GlobAsync(SmbPath.Join(root, SmbPath.NormalizePattern(pattern)), token);
            Equal(string.Join(", ", expected.Select(name => SmbPath.Join(root, name))),
                string.Join(", ", matches), $"share glob {pattern}");
        }
    }

    private static void CheckRpc()
    {
        const uint callId = 0x12345678;
        Equal("05000B03100000004800000078563412B810B810000000000100000000000100" +
            "C84F324B7016D30112785A47BF6EE18803000000045D888AEB1CC9119FE808002B10486002000000",
            Convert.ToHexString(Msrpc.EncodeBind(callId)), "RPC bind request");
        Equal("05000003100000004C000000785634123400000000000F0000000200040000000000000004000000" +
            "41003DD8C4DC00000100000001000000040002000000000000000000FFFFFFFF00000000",
            Convert.ToHexString(Msrpc.EncodeShareEnum(callId, "A📄")), "RPC enumeration request");
        Equal("05000003100000004C000000785634123400000000000F0000000200040000000000000004000000" +
            "41003DD8C4DC00000000000001000000040002000000000000000000FFFFFFFF00000000",
            Convert.ToHexString(Msrpc.EncodeShareEnum(callId, "A📄", 0)), "RPC level-zero request");

        byte[] bindAck = Convert.FromHexString(RpcBindAck);
        var expectedAck = new MsrpcBindAck(new(5, 0, 12, 3, 0x10, 56, 0, callId), 5840, 5840, 21430);
        Equal(expectedAck, Msrpc.DecodeBindAck(bindAck, callId), "bind acknowledgment fields");
        Throws<SmbInvalidResponseException>(() => Msrpc.DecodeBindAck(bindAck, callId + 1), "bind call ID");
        Throws<SmbInvalidResponseException>(() => Msrpc.DecodeBindAck(bindAck.AsSpan(0, 24), callId),
            "bind acknowledgment missing presentation context");

        byte[] levelOne = Convert.FromHexString("010000000100000000000200020000000400020002000000" +
            "08000200000000000C000200100002000000000000000000" +
            "04000000000000000400000041003DD8C4DC0000" +
            "02000000000000000200000078000000" +
            "02000000000000000200000042000000" +
            "020000000000000000000000");
        Equal("A📄, B", string.Join(", ", Msrpc.DecodeShareNames(levelOne)), "level-one response with optional remark");
        Throws<SmbInvalidResponseException>(() => Msrpc.DecodeShareNames(levelOne.AsSpan(0, levelOne.Length - 4)),
            "truncated enum reply");

        byte[] levelZero = Convert.FromHexString("00000000000000000000020001000000040002000100000008000200" +
            "02000000000000000200000041000000010000000000000000000000");
        Equal("A", Msrpc.DecodeShareNames(levelZero).Single(), "level-zero response");

        byte[] response = Convert.FromHexString(RpcLevelZeroResult5);
        var expectedResponse = new MsrpcResponseHeader(new(5, 0, 2, 3, 0x10, 80, 0, callId), 56, 0, 7);
        Equal(expectedResponse, Msrpc.DecodeResponseHeader(response, callId), "enumeration response header");
        Throws<SmbInvalidResponseException>(() => Msrpc.DecodeResponseHeader(response.AsSpan(0, 23), callId),
            "truncated enumeration response header");
        using var stub = new MemoryStream();
        Equal(true, Msrpc.AppendResponse(stub, response, expectedResponse, first: true), "complete response fragment");
        Equal("A", Msrpc.DecodeShareNames(stub.ToArray()).Single(), "enumeration with Windows result 5");

        const string utf16 = "A📄\0";
        var destination = new byte[12];
        Array.Fill(destination, (byte)0xcc);
        Equal(8, ClientWire.Utf16ByteCount(utf16), "UTF-16 byte count with supplementary character");
        Equal(8, ClientWire.Utf16(utf16, destination), "UTF-16 bytes written");
        Equal("41003DD8C4DC0000CCCCCCCC", Convert.ToHexString(destination), "UTF-16 caller buffer");
        Equal("41003DD8C4DC0000", Convert.ToHexString(ClientWire.Utf16(utf16)), "UTF-16 allocated buffer");
        Equal(utf16, ClientWire.Utf16(Convert.FromHexString("41003DD8C4DC00000000FF")), "UTF-16 drops one terminal NUL");
        Equal("\uFFFD", ClientWire.Utf16(Convert.FromHexString("00D8FF")), "UTF-16 replaces unpaired surrogate");
        Equal("The operation completed successfully. ", SmbStatus.GetMessage(0), "NTSTATUS alias text");
        Equal("", SmbStatus.GetMessage(0xdeadbeef), "unknown NTSTATUS text");
    }

    private static void Equal<T>(T expected, T actual, string description)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"{description}: expected {expected}, got {actual}");
    }

    private static T Throws<T>(Action action, string description) where T : Exception
    {
        try
        {
            action();
        }
        catch (T error)
        {
            return error;
        }
        throw new InvalidOperationException($"{description}: expected {typeof(T).Name}");
    }
}
