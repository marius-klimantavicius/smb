using Smb.Server.Sqlite;
using Smb.Wire;

namespace Smb.Server.Vfs;

/// <summary>A persistent disk share backed by one managed SQLite database. Dispose after stopping the server.</summary>
public sealed partial class SqliteBackend : IBackend, IRemover, IDisposable
{
    private const int ApplicationId = 0x534D4256; // SMBV
    private const long RootId = 1;
    private const int ChunkSize = 65536;
    private const uint DirectoryAttribute = 0x10;
    private const uint ArchiveAttribute = 0x20;
    private readonly Lock _gate = new Lock();
    private readonly SqliteConnection _db;
    private readonly Dictionary<long, int> _opens = [];
    private bool _disposed;

    public SqliteBackend(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        _db = new SqliteConnection(new SqliteConnectionString(Path.GetFullPath(databasePath), SqliteOpenFlags.ReadWrite | SqliteOpenFlags.Create | SqliteOpenFlags.PrivateCache, storeDateTimeAsTicks: true));

        try
        {
            _db.ExecuteNonQuery("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE");

            var app = Scalar("PRAGMA application_id");
            var version = Scalar("PRAGMA user_version");
            if (app == 0 && version == 0 && Scalar("SELECT count(*) FROM sqlite_schema") == 0)
                Initialize();
            else if (app != ApplicationId || version != 1)
                throw new InvalidDataException("The database is not a supported SMB SQLite filesystem.");

            // Reservations beyond EOF last until the last handle closes. Recover any left by a stopped host.
            _db.ExecuteNonQuery("CREATE TABLE IF NOT EXISTS allocations(entry INTEGER PRIMARY KEY REFERENCES entries(id) ON DELETE CASCADE, size INTEGER NOT NULL)");
            long entry;
            while ((entry = Scalar("SELECT entry FROM allocations LIMIT 1")) != 0)
                ReleaseAllocation(entry);

            if (!Stat(RootId).IsDir)
                throw new InvalidDataException("The SQLite share root must be a directory.");

            _db.ExecuteNonQuery("COMMIT");
        }
        catch
        {
            _db.Dispose();
            throw;
        }
    }

    public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        var parts = Components(options.Path);
        lock (_gate)
        {
            Check(cancellationToken);

            var disposition = (CreateDisposition)options.Disposition;
            if (!Enum.IsDefined(disposition))
                throw new ArgumentOutOfRangeException(nameof(options));

            var parent = parts.Length == 0 ? RootId : Walk(parts.AsSpan()[..^1], cancellationToken);
            var id = parts.Length == 0 ? RootId : Find(parent, parts[^1]);
            if (id == 0)
            {
                if (disposition is CreateDisposition.Open or CreateDisposition.Overwrite)
                    throw new FileNotFoundException("Entry does not exist.", options.Path);

                using var transaction = new Transaction(_db);
                id = Create(parent, parts[^1], options.CreateDir);
                transaction.Commit();
            }
            else
            {
                if (disposition == CreateDisposition.Create)
                    throw new ObjectNameCollisionException(options.Path);

                var stat = Stat(id);
                if (options.CreateDir && !stat.IsDir)
                    throw new IOException("The entry is not a directory.");

                if (disposition is CreateDisposition.Overwrite or CreateDisposition.OverwriteIf or CreateDisposition.Supersede)
                {
                    RequireWritableFile(stat);

                    using var transaction = new Transaction(_db);
                    Resize(id, 0);
                    Touch(id);
                    transaction.Commit();
                }
            }

            _opens[id] = _opens.GetValueOrDefault(id) + 1;
            return new Handle(this, id, options.Append);
        }
    }

    public void Remove(string path, CancellationToken cancellationToken = default)
    {
        var parts = Components(path);
        lock (_gate)
        {
            Check(cancellationToken);
            if (parts.Length == 0)
                throw new UnauthorizedAccessException("The root cannot be removed.");

            var parent = Walk(parts.AsSpan()[..^1], cancellationToken);
            RemoveEntry(Find(parent, parts[^1]));
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
                return;

            _disposed = true;
            _db.Dispose();
            _opens.Clear();
        }
    }

    private void Initialize()
    {
        _db.ExecuteNonQuery("""
            CREATE TABLE entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT, parent INTEGER REFERENCES entries(id),
                name TEXT NOT NULL, name_key TEXT NOT NULL, size INTEGER NOT NULL DEFAULT 0,
                attributes INTEGER NOT NULL, created INTEGER NOT NULL, accessed INTEGER NOT NULL,
                written INTEGER NOT NULL, changed INTEGER NOT NULL, UNIQUE(parent, name_key));
            CREATE TABLE chunks (
                entry INTEGER NOT NULL REFERENCES entries(id) ON DELETE CASCADE, number INTEGER NOT NULL,
                data BLOB NOT NULL, PRIMARY KEY(entry, number)) WITHOUT ROWID;
            """);

        var now = Now();
        Execute($"INSERT INTO entries(id,parent,name,name_key,attributes,created,accessed,written,changed) VALUES({RootId},NULL,'','',{(long)DirectoryAttribute},{now},{now},{now},{now})");
        _db.ExecuteNonQuery(FormattableString.Invariant($"PRAGMA application_id={ApplicationId}; PRAGMA user_version=1"));
    }

    private void Check(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(_disposed, this);
    }

    private static string[] Components(string path)
    {
        ArgumentNullException.ThrowIfNull(path);

        var parts = path.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries);
        if (parts.Any(p => p == ".." || p.Contains(':') || p.Contains('\0') || p.Length > 255))
            throw new UnauthorizedAccessException("Invalid share path.");

        return Array.FindAll(parts, p => p != ".");
    }

    private long Scalar(string sql) => _db.QueryFirstOrDefault<SqliteScalarInt64>(sql).Value;
    private long Number(SqliteCommandText sql) => _db.QueryFirstOrDefault<SqliteScalarInt64>(sql).Value;
    private void Execute(SqliteCommandText sql) => _db.ExecuteNonQuery(sql);
    private static long Now() => DateTimeOffset.UtcNow.ToFileTime();

    private long Find(long parent, string name) => Number($"SELECT id FROM entries WHERE parent={parent} AND name_key={name.ToUpperInvariant()}");

    private long Walk(ReadOnlySpan<string> parts, CancellationToken token)
    {
        var id = RootId;
        foreach (var part in parts)
        {
            token.ThrowIfCancellationRequested();

            var child = Find(id, part);
            if (child == 0)
                throw new DirectoryNotFoundException(part);

            if (!Stat(child).IsDir)
            {
                throw new IOException("A path component is not a directory.");
            }

            id = child;
        }

        return id;
    }

    private long Create(long parent, string name, bool directory)
    {
        var now = Now();
        Execute($"""
            INSERT INTO entries(parent,name,name_key,attributes,created,accessed,written,changed)
            VALUES({parent},{name},{name.ToUpperInvariant()},{(long)(directory ? DirectoryAttribute : ArchiveAttribute)},{now},{now},{now},{now})
            """);

        var id = _db.LastInsertRowId;
        Touch(parent);
        return id;
    }

    private void Touch(long id)
    {
        var now = Now();
        Execute($"UPDATE entries SET changed={now},written={now} WHERE id={id}");
    }

    private void RemoveEntry(long id)
    {
        using var transaction = new Transaction(_db);
        Delete(id);
        transaction.Commit();
    }

    private void Delete(long id)
    {
        if (id == RootId || _opens.ContainsKey(id))
            throw new UnauthorizedAccessException("The root or an open entry cannot be removed.");

        var stat = Stat(id);
        if ((stat.Attributes & 1) != 0 || (stat.IsDir && Number($"SELECT EXISTS(SELECT 1 FROM entries WHERE parent={id})") != 0))
            throw new UnauthorizedAccessException("The entry is read-only or the directory is not empty.");

        var parent = Number($"SELECT parent FROM entries WHERE id={id}");
        Execute($"DELETE FROM entries WHERE id={id}");
        Touch(parent);
    }

    private void Rename(long id, string path, bool replace, CancellationToken token)
    {
        var parts = Components(path);
        if (id == RootId || parts.Length == 0)
            throw new UnauthorizedAccessException("The share root cannot be renamed or replaced.");

        var parent = Walk(parts.AsSpan()[..^1], token);
        var name = parts[^1];
        var existing = Find(parent, name);
        var stat = Stat(id);
        if (stat.IsDir && Number($"""
            WITH RECURSIVE ancestors(id) AS (SELECT {parent} UNION ALL
                SELECT entries.parent FROM entries JOIN ancestors ON entries.id=ancestors.id WHERE entries.parent IS NOT NULL)
            SELECT EXISTS(SELECT 1 FROM ancestors WHERE id={id})
            """) != 0)
        {
            throw new IOException("A directory cannot move inside itself.");
        }

        using var transaction = new Transaction(_db);
        if (existing != 0 && existing != id)
        {
            if (!replace)
                throw new ObjectNameCollisionException(path);
            if (Stat(existing).IsDir != stat.IsDir)
                throw new IOException("Source and destination have different types.");

            Delete(existing);
        }

        var oldParent = Number($"SELECT parent FROM entries WHERE id={id}");
        Execute($"UPDATE entries SET parent={parent},name={name},name_key={name.ToUpperInvariant()},changed={Now()} WHERE id={id}");
        Touch(oldParent);
        if (oldParent != parent)
            Touch(parent);

        transaction.Commit();
    }

    private FileInfo Stat(long id)
    {
        using var reader = _db.ExecuteReader($"SELECT name,size,attributes,created,accessed,written,changed,(SELECT size FROM allocations WHERE entry=entries.id) FROM entries WHERE id={id}");
        if (!reader.Read())
            throw new FileNotFoundException("The entry no longer exists.");

        return Metadata(reader);
    }

    private static FileInfo Metadata(SqliteDataReader reader)
    {
        static FiletimeTimestamp Time(long value) => Filetime.FiletimeToTime(unchecked((ulong)value));
        static DateTimeOffset Project(FiletimeTimestamp value) => value.TryToDateTimeOffset(out var time) ? time : default;

        var attributes = (uint)reader.GetInt64(2);
        var created = Time(reader.GetInt64(3));
        var accessed = Time(reader.GetInt64(4));
        var written = Time(reader.GetInt64(5));
        var changed = Time(reader.GetInt64(6));
        return new FileInfo(reader.GetString(0)!, reader.GetInt64(1), (attributes & DirectoryAttribute) != 0, attributes, Project(created), Project(accessed), Project(written), Project(changed))
        {
            CreationTimestamp = created,
            LastAccessTimestamp = accessed,
            LastWriteTimestamp = written,
            ChangeTimestamp = changed,
            UseStoredAttributes = true,
            AllocationSize = reader.IsDBNull(7) ? reader.GetInt64(1) : Math.Max(reader.GetInt64(1), reader.GetInt64(7)),
        };
    }

    private static void RequireWritableFile(FileInfo stat)
    {
        if (stat.IsDir || (stat.Attributes & 1) != 0)
            throw new UnauthorizedAccessException("Expected a writable regular file.");
    }

    private sealed class Transaction : IDisposable
    {
        private readonly SqliteConnection _connection;

        public Transaction(SqliteConnection connection)
        {
            _connection = connection;
            connection.ExecuteNonQuery("BEGIN IMMEDIATE");
        }

        public void Commit() => _connection.ExecuteNonQuery("COMMIT");

        public unsafe void Dispose()
        {
            // SQLite can roll back a transaction itself, for example when the volume fills up.
            if (Managed.Database.Sqlite.sqlite3_get_autocommit(_connection.Handle) == 0)
                _connection.ExecuteNonQuery("ROLLBACK");
        }
    }
}
