using System.Text;
using Smb.Client;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestDirFsGlobAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);

        // go-smb2 v1.1.0 starts with the joined pattern, then checks directory entries as it visits them.
        var normal = share.DirFS("docs");
        Task<IReadOnlyList<string>> glob = normal.GlobAsync("./a.txt", token);
        await peer.RespondCreateAsync(token, expectedPath: @"docs\a.txt");
        await peer.RespondCloseAsync(token);
        await ExpectMatchesAsync(glob, "a.txt");

        glob = normal.GlobAsync("", token);
        await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: @"docs\");
        await peer.RespondCloseAsync(token);
        await ExpectMatchesAsync(glob, "");

        // The slash after the configured root and the one in the pattern are separate components.
        glob = normal.GlobAsync("/a*/*.txt", token);
        await RespondDirectoryAsync(@"docs\", "a*", ["ab"]);
        await RespondDirectoryAsync(@"docs\\ab", "*.txt", ["a.txt"]);
        await ExpectMatchesAsync(glob, @"\ab\a.txt");

        glob = normal.GlobAsync("/*[-].txt", token);
        await RespondDirectoryAsync(@"docs\", "*?.txt", status: StatusAccessDenied);
        try
        {
            await glob;
            throw new InvalidOperationException("Expected the directory read error before matching any entries.");
        }
        catch (SmbPathException error) when (error is { Operation: "readdir", Path: @"docs\",
                   InnerException: UnauthorizedAccessException { InnerException: SmbResponseException { Status: StatusAccessDenied } } })
        {
        }

        await ExpectBadPatternAsync(normal.GlobAsync("[-].txt", token));
        glob = normal.GlobAsync("*[-].txt", token);
        await RespondDirectoryAsync("docs", "*?.txt");
        await ExpectMatchesAsync(glob);
        glob = normal.GlobAsync("*[-].txt", token);
        await RespondDirectoryAsync("docs", "*?.txt", ["a.txt"]);
        await ExpectBadPatternAsync(glob);

        var brackets = share.DirFS("notes[1]");
        foreach (string pattern in new[] { "*.txt", "a.txt", "child/*.txt", "*[-].txt", "" })
            await ExpectMatchesAsync(brackets.GlobAsync(pattern, token));
        await ExpectBadPatternAsync(brackets.GlobAsync("[", token));
        await ExpectBadPatternAsync(share.DirFS("bad[").GlobAsync("*.txt", token));
        await ExpectMatchesAsync(share.DirFS("notes[1]/bad*[-]").GlobAsync("*.txt", token));
        await ExpectMatchesAsync(normal.GlobAsync("../notes1/a.txt", token));
        await ExpectMatchesAsync(normal.GlobAsync("../notes1/*.txt", token));
        await ExpectMatchesAsync(normal.GlobAsync("/../notes1/*.txt", token));
        await ExpectShapeAsync(normal.GlobOrNullAsync("../notes1/*.txt", token), null);
        await ExpectShapeAsync(brackets.GlobOrNullAsync("*.txt", token), null);
        await peer.ExpectNoMessageAsync();

        const string wildcardRoot = @"parent\α*[📄]*";
        var wildcard = share.DirFS(wildcardRoot);
        glob = wildcard.GlobAsync("child/α-?.txt", token);
        await RespondDirectoryAsync(wildcardRoot, "child", ["child"]);
        await RespondDirectoryAsync(wildcardRoot + @"\child", "α-?.txt", ["α-📄.txt"]);
        await ExpectMatchesAsync(glob, @"child\α-📄.txt");

        glob = wildcard.GlobAsync("", token);
        await RespondDirectoryAsync(wildcardRoot, "", ["child"]);
        await ExpectMatchesAsync(glob);

        glob = share.DirFS("bad*[-]").GlobAsync("*.txt", token);
        await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: "bad*[-]");
        await peer.RespondCloseAsync(token);
        await ExpectBadPatternAsync(glob);

        glob = share.DirFS("missing*[-]").GlobAsync("*.txt", token);
        Message missing = await peer.ReceiveAsync(CmdCreate, token);
        if (ClientRequestWire.DecodeCreate(missing.Body).Name != "missing*[-]")
            throw new InvalidOperationException("Expected a lookup of the configured root.");
        await peer.RespondErrorAsync(missing, StatusObjectNameNotFound, token);
        await ExpectMatchesAsync(glob);

        foreach (bool rooted in new[] { false, true })
        {
            Task<IReadOnlyList<string>> Apply(string pattern) => rooted
                ? normal.GlobAsync(pattern, token)
                : share.GlobAsync(@"docs\" + pattern, token);

            glob = Apply("?.txt");
            await RespondDirectoryAsync("docs", "?.txt", ["𐀀.txt", "\uE000.txt", "é.txt"]);
            await ExpectMatchesAsync(glob, rooted
                ? ["é.txt", "\uE000.txt", "𐀀.txt"]
                : [@"docs\é.txt", "docs\\\uE000.txt", @"docs\𐀀.txt"]);

            // go-smb2 clears earlier matches when a later directory reports STATUS_NO_SUCH_FILE.
            glob = Apply("*/hit.txt");
            await RespondDirectoryAsync("docs", "*", ["z-empty", "a-found"]);
            await RespondDirectoryAsync(@"docs\a-found", "hit.txt", ["hit.txt"]);
            await RespondDirectoryAsync(@"docs\z-empty", "hit.txt", status: StatusNoSuchFile);
            await ExpectMatchesAsync(glob);
        }

        foreach (bool rooted in new[] { false, true })
        {
            Task<IReadOnlyList<string>?> Apply(string pattern) => rooted
                ? normal.GlobOrNullAsync(pattern, token)
                : share.GlobOrNullAsync(@"docs\" + pattern, token);

            var shaped = Apply("missing.txt");
            Message missingLiteral = await peer.ReceiveAsync(CmdCreate, token);
            if (ClientRequestWire.DecodeCreate(missingLiteral.Body).Name != @"docs\missing.txt")
                throw new InvalidOperationException("Expected a literal lookup in docs.");
            await peer.RespondErrorAsync(missingLiteral, StatusObjectNameNotFound, token);
            await ExpectShapeAsync(shaped, null);

            shaped = Apply("*.txt");
            await RespondDirectoryAsync("docs", "*.txt");
            await ExpectShapeAsync(shaped, null);

            shaped = Apply("[a].txt");
            await RespondDirectoryAsync("docs", "?.txt", ["b.txt"]);
            await ExpectShapeAsync(shaped, null);

            shaped = Apply("missing*.txt");
            await RespondDirectoryAsync("docs", "missing*.txt", status: StatusNoSuchFile);
            await ExpectShapeAsync(shaped, []);

            shaped = Apply("*/hit.txt");
            await RespondDirectoryAsync("docs", "*", ["z-empty", "a-found"]);
            await RespondDirectoryAsync(@"docs\a-found", "hit.txt", ["hit.txt"]);
            await RespondDirectoryAsync(@"docs\z-empty", "hit.txt", status: StatusNoSuchFile);
            await ExpectShapeAsync(shaped, []);

            shaped = Apply("missing*/hit.txt");
            await RespondDirectoryAsync("docs", "missing*", status: StatusNoSuchFile);
            await ExpectShapeAsync(shaped, null);

            shaped = Apply("[a-z].txt");
            await RespondDirectoryAsync("docs", "?.txt", ["b.txt", "a.txt"]);
            await ExpectShapeAsync(shaped, rooted ? ["a.txt", "b.txt"] : [@"docs\a.txt", @"docs\b.txt"]);

            await ExpectBadPatternAsync(Apply("["));
            shaped = Apply("*.txt");
            await RespondDirectoryAsync("docs", "*.txt", status: StatusAccessDenied);
            await ExpectPathErrorAsync(shaped, "readdir", "docs", error =>
                error is UnauthorizedAccessException { InnerException: SmbResponseException { Status: StatusAccessDenied } });
        }

        async Task RespondDirectoryAsync(string path, string pattern, string[]? names = null,
            uint status = StatusNoMoreFiles)
        {
            await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: path);
            await peer.RespondCloseAsync(token);
            await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: path);
            Message query = await peer.ReceiveAsync(CmdQueryDirectory, token);
            var fields = new QueryDirectoryRequest();
            fields.Parse(query.Packet);
            if (!fields.FileName.Span.SequenceEqual(Encoding.Unicode.GetBytes(pattern)))
                throw new InvalidOperationException($"Expected a directory query for {pattern} in {path}.");
            foreach (string name in names ?? [])
            {
                byte[] encoded = Utf16(name);
                byte[] entry = new byte[FileDirInfoMinSize + encoded.Length];
                Put32(entry.AsSpan(60), (uint)encoded.Length);
                encoded.CopyTo(entry, FileDirInfoMinSize);
                await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(entry), token);
                query = await peer.ReceiveAsync(CmdQueryDirectory, token);
            }
            await peer.RespondErrorAsync(query, status, token);
            await peer.RespondCloseAsync(token);
        }

        static async Task ExpectMatchesAsync(Task<IReadOnlyList<string>> result, params string[] expected)
        {
            IReadOnlyList<string> actual = await result;
            if (!actual.SequenceEqual(expected))
                throw new InvalidOperationException($"Expected [{string.Join(", ", expected)}], got [{string.Join(", ", actual)}].");
        }

        static async Task ExpectShapeAsync(Task<IReadOnlyList<string>?> result, string[]? expected)
        {
            IReadOnlyList<string>? actual = await result;
            if (expected is null ? actual is not null : actual is null || !actual.SequenceEqual(expected))
                throw new InvalidOperationException($"Expected {Describe(expected)}, got {Describe(actual)}.");

            static string Describe(IReadOnlyList<string>? matches) =>
                matches is null ? "null" : $"[{string.Join(", ", matches)}]";
        }

        static async Task ExpectBadPatternAsync(Task result)
        {
            try { await result; }
            catch (SmbBadPatternException) { return; }
            throw new InvalidOperationException("Expected a glob syntax error.");
        }
    }
}
