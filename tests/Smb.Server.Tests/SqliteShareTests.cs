using System.Net;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Sqlite;
using Smb.Server.Vfs;
using Smb.Wire;
using static Smb.Wire.WireConstants;
using Update = Smb.Server.Vfs.SetInfoRequest;

public sealed class SqliteShareTests
{
    [Fact]
    public async Task SignedShareSurvivesRestart()
    {
        using var scratch = new Scratch();
        var database = Path.Combine(scratch.Path, "files.db");
        var payload = new byte[32768];
        new Random(34).NextBytes(payload);
        for (var pass = 0; pass < 2; pass++)
        {
            if (pass == 1)
            {
                var copy = Path.Combine(scratch.Path, "restored.db");
                File.Copy(database, copy);
                database = copy;
            }

            using var backend = new SqliteBackend(database);
            var accounts = new MemoryCredentials();
            accounts.Add("TEST", "user", "password");

            await using var server = new SmbServer(new SmbServerOptions
            {
                EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                Authentication = NtlmServer.CreateFactory(accounts, "SERVER"),
                RequireSigning = true,
                Shares = [new DiskShare("data", backend)],
            });
            using var stop = new CancellationTokenSource();
            var listening = server.ListenAndServeAsync(stop.Token);

            try
            {
                await using var peer = await Peer.ConnectAsync(server);
                await peer.NegotiateAsync(DialectSMB302);
                await peer.AuthenticateNtlmAsync("user", "password", "TEST");
                await peer.TreeConnectAsync("data");
                if (pass == 0)
                {
                    var directory = await peer.CreateAsync("docs", FileCreate, FileDirectoryFile);
                    await peer.CloseAsync(new WireId(directory.Body[64..80]));
                }

                var reply = await peer.CreateAsync(@"docs\O'Brien-雪.bin", pass == 0 ? FileCreate : FileOpen);
                var id = new WireId(reply.Body[64..80]);
                if (pass == 0)
                {
                    await peer.WriteAsync(id, payload, 65534);
                    await peer.FlushAsync(id);
                }
                else
                {
                    var read = await peer.ReadAsync(id, (uint)payload.Length, 65534);
                    Assert.Equal(payload, read.Packet.AsSpan(read.Body[2], payload.Length).ToArray());

                    var newName = System.Text.Encoding.Unicode.GetBytes(@"docs\moved.bin");
                    var rename = new byte[20 + newName.Length];
                    System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(rename.AsSpan(16), newName.Length);
                    newName.CopyTo(rename, 20);
                    await peer.SetInfoAsync(id, FileRenameInformation, rename);

                    var replacement = await peer.CreateAsync(@"docs\O'Brien-雪.bin", FileCreate);
                    await peer.CloseAsync(new WireId(replacement.Body[64..80]));
                    await peer.SetInfoAsync(id, FileDispositionInformation, [1]);
                }

                await peer.CloseAsync(id);
                if (pass == 1)
                {
                    await peer.CreateAsync(@"docs\temporary.bin", FileCreate, FileDeleteOnClose);
                    await peer.SendAsync(CmdTreeDisconnect, [4, 0, 0, 0]);
                }
            }
            finally
            {
                await stop.CancelAsync();
                await listening;
            }

            Assert.False(Directory.Exists(Path.Combine(scratch.Path, "docs")));
        }

        using var reopened = new SqliteBackend(database);
        var folder = reopened.Open(new OpenOptions("DOCS", CreateDisposition.Open));
        var remaining = Assert.Single(folder.Enumerate("*"));
        Assert.Equal("O'Brien-雪.bin", remaining.Name);
        Assert.Equal(0, remaining.Size);
        folder.Close();
    }

    [Fact]
    public void SparseWritesMetadataAndRename()
    {
        using var scratch = new Scratch();
        using var backend = new SqliteBackend(Path.Combine(scratch.Path, "files.db"));
        backend.Open(new OpenOptions("A", CreateDisposition.Create, createDir: true)).Close();
        backend.Open(new OpenOptions("A/B", CreateDisposition.Create, createDir: true)).Close();

        var file = backend.Open(new OpenOptions("a/b/sparse", CreateDisposition.OpenIf));
        var update = (ISetInfoer)file;
        var offset = (1L << 32) - 1;
        file.Write(offset, [1, 2, 3]);

        var data = new byte[6];
        Assert.Equal(5, file.Read(offset - 2, data));
        Assert.Equal(new byte[] { 0, 0, 1, 2, 3, 0 }, data);
        update.SetInfo(new Update { EndOfFile = offset + 1 });

        var stamp = DateTimeOffset.Parse("2020-01-02T03:04:05Z");
        update.SetInfo(new Update { EndOfFile = offset + 4, LastWriteTime = stamp, Attributes = 2 });
        Assert.Equal(5, file.Read(offset - 1, data));
        Assert.Equal(new byte[] { 0, 1, 0, 0, 0, 0 }, data);
        Assert.Equal(2u, file.Stat().Attributes);
        Assert.Equal(stamp, file.Stat().LastWrite);

        var before = file.Stat();
        update.SetInfo(new Update());
        Assert.Equal(before, file.Stat());

        var directory = backend.Open(new OpenOptions("A", CreateDisposition.Open));
        Assert.Throws<IOException>(() => ((IRenamer)directory).Rename("a/b/c", false));
        ((IRenamer)directory).Rename("moved", false);
        Assert.Throws<UnauthorizedAccessException>(() => backend.Remove("moved/b"));
        ((IRenamer)file).Rename("moved/b/renamed", false);
        Assert.Throws<ObjectNameCollisionException>(() => backend.Open(new OpenOptions("moved/B/RENAMED", CreateDisposition.Create)));

        var folder = backend.Open(new OpenOptions("moved/b", CreateDisposition.Open));
        Assert.Equal("renamed", Assert.Single(folder.Enumerate("REN*")).Name);
        Assert.Throws<UnauthorizedAccessException>(() => backend.Open(new OpenOptions("../outside", CreateDisposition.Create)));
        file.Close();
        Assert.Throws<ObjectDisposedException>(() => file.Stat());
        backend.Remove("moved/b/renamed");
        folder.Close();
        backend.Remove("moved/b");
        directory.Close();
        backend.Remove("moved");
    }

    [Fact]
    public void RefusesAnUnrelatedDatabase()
    {
        using var scratch = new Scratch();
        var path = Path.Combine(scratch.Path, "existing.db");
        using (var other = new SqliteConnection(path))
            other.ExecuteNonQuery("CREATE TABLE marker(value INTEGER); INSERT INTO marker VALUES(37)");
        Assert.Throws<InvalidDataException>(() => new SqliteBackend(path));

        using var reopened = new SqliteConnection(path);
        Assert.Equal(37, reopened.QueryFirstOrDefault<SqliteScalarInt32>("SELECT value FROM marker").Value);
    }

    [Fact]
    public void OnlyOneBackendOwnsTheDatabaseAtATime()
    {
        using var scratch = new Scratch();
        var path = Path.Combine(scratch.Path, "share.db");
        using (var owner = new SqliteBackend(path))
        {
            owner.Open(new OpenOptions("first", CreateDisposition.Create, createDir: true)).Close();

            var error = Assert.Throws<SqliteException>(() => new SqliteBackend(path));
            Assert.Equal(Managed.Database.Sqlite.SQLITE_BUSY, error.Result);
        }

        using var next = new SqliteBackend(path);
        var folder = next.Open(new OpenOptions("first", CreateDisposition.Open, createDir: true));
        Assert.True(folder.Stat().IsDir);
        folder.Close();
    }
}
