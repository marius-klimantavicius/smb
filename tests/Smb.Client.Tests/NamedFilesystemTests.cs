using System.Globalization;
using System.Text;
using System.Text.Json;
using Smb.Authentication;
using Smb.Client;

internal static class NamedFilesystemTests
{
    private const UnixFileMode DirectoryMode = (UnixFileMode)0x1ed; // 0755
    private const UnixFileMode ReadOnlyMode = (UnixFileMode)0x124; // 0444
    private static readonly byte[] Hello = "hello world!"u8.ToArray();

    internal static async Task RunAsync(string[] args)
    {
        bool contextOnly = args is ["--context-error", ..];
        if (contextOnly)
            args = args[1..];
        var (host, port, user, password, domain, first, second) =
            args is [var h, var p, var u, var pw, var d, var f, var s] ? (h, p, u, pw, d, f, s) :
            throw new ArgumentException("Expected host, port, user, password, domain, and two share names.");
        using var initiator = new NtlmInitiator(user, password, domain);
        var dialer = new Dialer { Initiator = initiator, Negotiator = new() { SpecifiedDialect = SmbDialect.Smb300 } };
        int serverPort = int.Parse(port, CultureInfo.InvariantCulture);
        await using SmbSession session = await dialer.ConnectAsync(host, serverPort);
        await using SmbShare share = await session.MountAsync(first);
        await using SmbShare otherShare = await session.MountAsync(second);
        var results = new Dictionary<string, List<string>>();
        IReadOnlyDictionary<string, ContextErrorReferenceTests.Observation>? contextError = null;

        if (contextOnly)
        {
            await RunContextErrorAsync();
            await FinishAsync();
            return;
        }

        await InDirectory("TestDirFS", async (root, notes) =>
        {
            await SeedRootedAsync(root);
            SmbDirectoryFileSystem fs = share.DirFS(root);
            Match(notes, "walk from .", await WalkAsync(fs, "."), [".", "hello", "hello/hello2.txt", "hello.txt"]);
            Match(notes, "walk from hello", await WalkAsync(fs, "hello"), ["hello", "hello/hello2.txt"]);
        });

        await InDirectory("TestGlobFS", async (root, notes) =>
        {
            await SeedRootedAsync(root);
            SmbDirectoryFileSystem fs = share.DirFS(root);
            Match(notes, "hello.txt", await fs.GlobOrNullAsync("hello.txt"), ["hello.txt"]);
            Match(notes, "hel?o.txt", await fs.GlobOrNullAsync("hel?o.txt"), ["hello.txt"]);
            Match(notes, "*", await fs.GlobOrNullAsync("*"), ["hello", "hello.txt"]);
            Match(notes, "*/*", await fs.GlobOrNullAsync("*/*"), [@"hello\hello2.txt"]);
        });

        await InDirectory("TestReaddir", async (root, notes) =>
        {
            await using SmbFile empty = await share.OpenAsync(root);
            Check(notes, "initial directory count", (await empty.ReadDirectoryAsync(-1)).Count, 0);
            await WithTemporaryFileAsync(root + @"\testFile", notes, async _ =>
            {
                await using SmbFile populated = await share.OpenAsync(root);
                Check(notes, "populated directory count", (await populated.ReadDirectoryAsync(-1)).Count, 1);
                if ((await populated.ReadDirectoryWithResultAsync(1)).Error is not EndOfStreamException)
                    notes.Add("positive-count read should report EOF");
            });
        });

        await InDirectory("TestFile", async (root, notes) =>
        {
            string path = root + @"\testFile";
            await WithTemporaryFileAsync(path, notes, async file =>
            {
                Check(notes, "name", file.Name, path);
                Check(notes, "first write count", await file.WriteStringAsync("test"), 4);
                Check(notes, "second write count", await file.WriteStringAsync("Content"), 7);
                Check(notes, "seek to start", await file.SeekAsync(0, SeekOrigin.Begin), 0L);
                var buffer = new byte[10];
                Check(notes, "first read count", await file.ReadAsync(buffer), 10);
                Check(notes, "first read data", Encoding.ASCII.GetString(buffer), "testConten");
                SmbFileStat stat = await file.StatAsync();
                Check(notes, "stat name", stat.Name, "testFile");
                Check(notes, "stat size", stat.Size, 11L);
                Check(notes, "is directory", stat.IsDirectory, false);
                await file.TruncateAsync(4);
                Check(notes, "seek from end", await file.SeekAsync(-3, SeekOrigin.End), 1L);
                int count = await file.ReadAsync(buffer);
                Check(notes, "tail count", count, 3);
                Check(notes, "tail content", Encoding.ASCII.GetString(buffer, 0, count), "est");
            });
        });

        await InDirectory("TestSymlink", async (root, notes) =>
        {
            string target = root + @"\testFile";
            string link = root + @"\linkToTestFile";
            await WithTemporaryFileAsync(target, notes, async file =>
            {
                await file.WriteStringAsync("testContent");
                try
                {
                    await share.CreateSymbolicLinkAsync(target, link);
                }
                catch (SmbPathException error) when (error.InnerException is SmbResponseException { Status: 0xc00000bb })
                {
                    notes.Add($"skip: {Describe(error)}");
                    return;
                }
                await RecordErrorsAsync(notes, async () =>
                {
                    SmbFileStat stat = await share.LstatAsync(link);
                    Check(notes, "link basename", stat.Name, "linkToTestFile");
                    Check(notes, "is link", stat.IsSymbolicLink, true);
                    Check(notes, "link target", await share.ReadLinkAsync(link), target);
                    SmbFile? followed = null;
                    try { followed = await share.OpenAsync(link); }
                    catch (SmbPathException) { /* Upstream makes following the link optional. */ }
                    if (followed is not null)
                    {
                        await using (followed)
                        using (var data = new MemoryStream())
                        {
                            await followed.WriteToAsync(data);
                            Check(notes, "followed data", Encoding.ASCII.GetString(data.ToArray()), "testContent");
                        }
                    }
                });
                await share.RemoveAsync(link);
            });
        });

        await InDirectory("TestIsXXX", async (root, notes) =>
        {
            string existing = root + @"\Exist";
            string missing = root + @"\notExist";
            string readOnly = root + @"\aaa";
            await WithTemporaryFileAsync(existing, notes, async _ =>
            {
                string collision = await ProbeOpenAsync(() => share.OpenFileAsync(existing,
                    SmbOpenFlags.Create | SmbOpenFlags.Exclusive));
                Check(notes, "exclusive open", collision, $"open {existing}: SmbAlreadyExistsException 0xc0000035 file already exists");
                Check(notes, "missing open", await ProbeOpenAsync(() => share.OpenAsync(missing)), $"open {missing}: missing");
                await share.WriteFileAsync(readOnly, "aaa"u8.ToArray(), ReadOnlyMode);
                try
                {
                    await share.WriteFileAsync(readOnly, "aaa"u8.ToArray(), ReadOnlyMode);
                    notes.Add("read-only overwrite: success");
                }
                catch (SmbPathException error) when (error.Path == readOnly && error.Operation == "open" &&
                    error.InnerException is UnauthorizedAccessException)
                {
                }

                using var deadline = new SmbDeadline(DateTimeOffset.UnixEpoch);
                using var canceled = new CancellationTokenSource();
                canceled.Cancel();
                Check(notes, "deadline", await ProbeOpenAsync(() => share.WithDeadline(deadline).CreateAsync(existing)),
                    $"open {existing}: deadline");
                Check(notes, "canceled create", await ProbeOpenAsync(() => share.WithContext(canceled.Token).CreateAsync(existing)),
                    $"open {existing}: canceled");
            });
        });

        await InDirectory("TestRename", async (root, notes) =>
        {
            string oldPath = root + @"\old";
            string newPath = root + @"\new";
            await using (SmbFile file = await share.CreateAsync(oldPath))
                await file.WriteStringAsync("testContent");
            await share.RenameAsync(oldPath, newPath);
            try
            {
                await share.StatAsync(oldPath);
                notes.Add("old path still exists");
            }
            catch (SmbPathException error) when (error is { Operation: "stat", InnerException: FileNotFoundException } &&
                error.Path == oldPath)
            {
            }
            await RecordErrorsAsync(notes, async () =>
                Check(notes, "renamed content", Encoding.ASCII.GetString(await share.ReadFileAsync(newPath)), "testContent"));
            await share.RemoveAsync(newPath);
        });

        await InDirectory("TestChtimes", async (root, notes) =>
        {
            string path = root + @"\testFile";
            await using (await share.CreateAsync(path)) { }
            var atime = new DateTimeOffset(2006, 1, 2, 15, 4, 5, TimeSpan.Zero);
            var mtime = new DateTimeOffset(2006, 3, 8, 19, 32, 5, TimeSpan.Zero);
            await share.SetTimesAsync(path, atime, mtime);
            Check(notes, "modified time", (await share.StatAsync(path)).LastWriteTime, mtime);
        });

        await InDirectory("TestChmod", (root, notes) =>
            WithTemporaryFileAsync(root + @"\testFile", notes, async file =>
            {
                Check(notes, "initial mode", (await file.StatAsync()).Mode, SmbShare.DefaultFileMode);
                await file.ChmodAsync(ReadOnlyMode);
                Check(notes, "modified mode", (await file.StatAsync()).Mode, ReadOnlyMode);
            }));

        await Run("TestListSharenames", async notes =>
        {
            IReadOnlyList<string> names = await session.ListShareNamesAsync();
            foreach (string name in new[] { "IPC$", "tmp", "tmp2" })
                if (!names.Contains(name))
                    notes.Add($"missing share {name} in [{string.Join(", ", names.Order(StringComparer.Ordinal))}]");
        });

        await InDirectory("TestServerSideCopy", async (root, notes) =>
        {
            string src = root + @"\src.txt";
            string dst = root + @"\dst.txt";
            await share.WriteFileAsync(src, Hello);
            await using SmbFile source = await share.OpenAsync(src);
            await using SmbFile destination = await share.CreateAsync(dst);
            Check(notes, "copied count", await source.WriteToAsync(destination), (long)Hello.Length);
            Check(notes, "copied data", Encoding.ASCII.GetString(await share.ReadFileAsync(dst)), "hello world!");
        });

        await RunContextErrorAsync();

        await InDirectory("TestRemoveAll", async (root, _) =>
        {
            await share.WriteFileAsync(root + @"\hello.txt", Hello);
            await share.CreateDirectoryAsync(root + @"\hello", DirectoryMode);
            await share.WriteFileAsync(root + @"\hello\hello.txt", Hello, ReadOnlyMode);
        });

        await InDirectory("TestGlob", async (root, notes) =>
        {
            foreach (string directory in new[] { "", "dir1", "dir2", "dir3" })
            {
                if (directory.Length != 0)
                    await share.CreateDirectoryAsync(root + "\\" + directory, DirectoryMode);
                foreach (string file in new[] { "abc.ext", "ab1.ext", "ab9.ext", "test", "tes" })
                    await share.WriteFileAsync(root + "\\" + directory + "\\" + file, Hello);
            }

            foreach ((string pattern, string[] expected) in new (string, string[])[]
            {
                ("ab[0-9].ext", ["ab1.ext", "ab9.ext"]),
                ("tes?", ["test"]),
                ("dir[0-2]/ab[0-9].ext", [@"dir1\ab1.ext", @"dir1\ab9.ext", @"dir2\ab1.ext", @"dir2\ab9.ext"]),
                ("*/ab[0-9].ext", [@"dir1\ab1.ext", @"dir1\ab9.ext", @"dir2\ab1.ext", @"dir2\ab9.ext",
                    @"dir3\ab1.ext", @"dir3\ab9.ext"]),
                ("*/abcd", [])
            })
            {
                Match(notes, pattern, await share.GlobOrNullAsync(root + "\\" + pattern),
                    expected.Select(path => root + "\\" + path));
            }
        });

        await FinishAsync();

        Task RunContextErrorAsync() => Run("TestContextError", async _ =>
            contextError = await ContextErrorReferenceTests.RunAsync(dialer, host, serverPort, session, share));

        async Task FinishAsync()
        {
            await otherShare.UnmountAsync();
            await share.UnmountAsync();
            string? logoff = null;
            try
            {
                await session.LogoffAsync();
            }
            catch (SmbInvalidResponseException error) when (error.RawMessage == "unverified packet returned")
            {
                logoff = error.Message;
            }
            Console.WriteLine(JsonSerializer.Serialize(new { checks = results, contextError, logoff }, JsonSerializerOptions.Web));
        }

        Task InDirectory(string name, Func<string, List<string>, Task> test) =>
            Run(name, async notes =>
            {
                string root = "testDir-PID-" + name;
                await share.CreateDirectoryAsync(root, DirectoryMode);
                await RecordErrorsAsync(notes, () => test(root, notes));
                await share.RemoveAllAsync(root);
            });

        async Task Run(string name, Func<List<string>, Task> test)
        {
            List<string> notes = [];
            results.Add(name, notes);
            await RecordErrorsAsync(notes, () => test(notes));
        }

        async Task WithTemporaryFileAsync(string path, List<string> notes, Func<SmbFile, Task> test)
        {
            SmbFile file = await share.CreateAsync(path);
            await RecordErrorsAsync(notes, async () =>
            {
                await using (file)
                    await test(file);
            });
            await share.RemoveAsync(path);
        }

        async Task SeedRootedAsync(string root)
        {
            await share.WriteFileAsync(root + "/hello.txt", Hello);
            await share.CreateDirectoryAsync(root + "/hello", DirectoryMode);
            await share.WriteFileAsync(root + "/hello/hello2.txt", Hello, ReadOnlyMode);
        }
    }

    private static async Task RecordErrorsAsync(List<string> notes, Func<Task> action)
    {
        try { await action(); }
        catch (Exception error) when (error is SmbPathException or SmbLinkException or SmbInvalidResponseException)
        {
            notes.Add(Describe(error));
        }
    }

    private static async Task<List<string>> WalkAsync(SmbDirectoryFileSystem fs, string path)
    {
        List<string> paths = [];
        await WalkAsync(path, (await fs.StatAsync(path)).IsDirectory);
        return paths;

        async Task WalkAsync(string name, bool directory)
        {
            paths.Add(name);
            if (!directory)
                return;
            foreach (SmbFileStat entry in await fs.ReadDirectoryAsync(name))
                await WalkAsync(name == "." ? entry.Name : name + "/" + entry.Name, entry.IsDirectory);
        }
    }

    private static async Task<string> ProbeOpenAsync(Func<Task<SmbFile>> open)
    {
        try
        {
            await using SmbFile file = await open();
            return "success";
        }
        catch (SmbPathException error)
        {
            return Describe(error);
        }
    }

    private static string Describe(Exception error) => error switch
    {
        SmbPathException path => $"{path.Operation} {path.Path}: {Cause(path.InnerException!)}",
        SmbLinkException link => $"{link.Operation} {link.OldPath} {link.NewPath}: {Cause(link.InnerException!)}",
        _ => Cause(error)
    };

    private static string Cause(Exception error) => error switch
    {
        SmbAlreadyExistsException exists => $"SmbAlreadyExistsException 0x{exists.Status:x8} {exists.Message}",
        SmbResponseException response => $"0x{response.Status:x8} {response.Message}",
        SmbContextException { IsTimeout: true } => "deadline",
        SmbContextException => "canceled",
        FileNotFoundException => "missing",
        _ => error.Message
    };

    private static void Check<T>(List<string> notes, string operation, T actual, T expected)
    {
        if (!EqualityComparer<T>.Default.Equals(actual, expected))
            notes.Add($"{operation}: {actual}");
    }

    private static void Match(List<string> notes, string operation, IReadOnlyList<string>? actual,
        IEnumerable<string> expected)
    {
        if (actual is null || !actual.SequenceEqual(expected))
            notes.Add($"{operation}: {(actual is null ? "null" : $"[{string.Join(", ", actual)}]")}");
    }
}
