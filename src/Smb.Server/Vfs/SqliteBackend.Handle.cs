using Smb.Server.Sqlite;
using Smb.Wire;

namespace Smb.Server.Vfs;

public sealed partial class SqliteBackend
{
    private HandleReadResult Read(long id, long offset, Span<byte> buffer, CancellationToken token)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);

        var stat = Stat(id);
        if (stat.IsDir)
            throw new IOException("Cannot read a directory as a file.");

        var length = (int)Math.Min(buffer.Length, Math.Max(0, stat.Size - offset));
        if (length > 0)
        {
            buffer[..length].Clear();

            var end = offset + length;
            using var reader = _db.ExecuteReader($"""
                SELECT number,data FROM chunks WHERE entry={id}
                AND number BETWEEN {offset / ChunkSize} AND {(end - 1) / ChunkSize} ORDER BY number
                """);
            while (reader.Read())
            {
                token.ThrowIfCancellationRequested();

                var start = reader.GetInt64(0) * ChunkSize;
                var bytes = reader.GetBlob(1)!;
                var withinChunk = (int)Math.Max(0, offset - start);
                var withinBuffer = (int)Math.Max(0, start - offset);
                var count = Math.Min(bytes.Length - withinChunk, length - withinBuffer);
                if (count > 0)
                    bytes.AsSpan(withinChunk, count).CopyTo(buffer[withinBuffer..]);
            }
        }

        return new HandleReadResult(length, length < buffer.Length);
    }

    private int Write(long id, long offset, ReadOnlySpan<byte> buffer, bool append, CancellationToken token)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);

        var stat = Stat(id);
        RequireWritableFile(stat);
        if (append)
            offset = stat.Size;
        if (offset > long.MaxValue - buffer.Length)
            throw new ArgumentOutOfRangeException(nameof(offset));
        if (buffer.IsEmpty)
            return 0;

        using var transaction = new Transaction(_db);
        var length = buffer.Length;
        while (!buffer.IsEmpty)
        {
            token.ThrowIfCancellationRequested();

            var number = offset / ChunkSize;
            var within = (int)(offset % ChunkSize);
            var count = Math.Min(buffer.Length, ChunkSize - within);
            byte[] data;
            if (count == ChunkSize)
            {
                data = buffer[..count].ToArray();
            }
            else
            {
                data = _db.QueryFirstOrDefault<SqliteScalarBlob>($"SELECT data FROM chunks WHERE entry={id} AND number={number}").Value ?? [];
                if (data.Length < within + count)
                    Array.Resize(ref data, within + count);

                buffer[..count].CopyTo(data.AsSpan(within));
            }

            Execute($"INSERT OR REPLACE INTO chunks(entry,number,data) VALUES({id},{number},{data})");
            buffer = buffer[count..];
            offset += count;
        }

        var now = Now();
        Execute($"UPDATE entries SET size=max(size,{offset}),written={now},changed={now} WHERE id={id}");
        transaction.Commit();
        return length;
    }

    private void Resize(long id, long length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);

        if (length <= Number($"SELECT size FROM entries WHERE id={id}"))
        {
            TrimChunks(id, length);
            Execute($"DELETE FROM allocations WHERE entry={id}");
        }

        Execute($"UPDATE entries SET size={length} WHERE id={id}");
    }

    private void TrimChunks(long id, long length)
    {
        var number = length / ChunkSize;
        var within = (int)(length % ChunkSize);
        Execute($"DELETE FROM chunks WHERE entry={id} AND number>={number + (within == 0 ? 0 : 1)}");
        if (within != 0)
            Execute($"UPDATE chunks SET data=substr(data,1,{within}) WHERE entry={id} AND number={number} AND length(data)>{within}");
    }

    private void ReleaseAllocation(long id)
    {
        TrimChunks(id, Number($"SELECT size FROM entries WHERE id={id}"));
        Execute($"DELETE FROM allocations WHERE entry={id}");
    }

    private void SetAllocationSize(long id, long size, CancellationToken token)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(size);

        var stat = Stat(id);
        RequireWritableFile(stat);

        using var transaction = new Transaction(_db);
        if (size > stat.AllocationSize)
        {
            if (size - stat.AllocationSize > Scalar("PRAGMA max_page_count") * Scalar("PRAGMA page_size"))
                SqliteException.Throw(Managed.Database.Sqlite.SQLITE_FULL, "Requested allocation exceeds the database capacity.");

            for (var offset = stat.AllocationSize; offset < size;)
            {
                token.ThrowIfCancellationRequested();

                var number = offset / ChunkSize;
                var start = number * ChunkSize;
                var bytes = (int)Math.Min(ChunkSize, size - start);

                // Keep existing bytes in the last partial chunk; reserve the rest as zero-filled storage.
                Execute($"""
                    INSERT INTO chunks(entry,number,data) VALUES({id},{number},zeroblob({bytes}))
                    ON CONFLICT(entry,number) DO UPDATE SET data=cast(data || zeroblob({bytes}-length(data)) AS blob)
                    WHERE length(data)<{bytes}
                    """);
                offset = start + bytes;
            }
        }
        else if (size < stat.AllocationSize)
        {
            TrimChunks(id, size);
        }

        if (size > stat.Size)
            Execute($"INSERT OR REPLACE INTO allocations(entry,size) VALUES({id},{size})");
        else
            Execute($"DELETE FROM allocations WHERE entry={id}");

        var now = Now();
        Execute($"UPDATE entries SET size=min(size,{size}), written=CASE WHEN size>{size} THEN {now} ELSE written END, changed={now} WHERE id={id}");
        transaction.Commit();
    }

    private List<FileInfo> List(long id, string pattern, CancellationToken token)
    {
        if (!Stat(id).IsDir)
            throw new IOException("Expected a directory.");

        var matcher = FilePattern.FromString(pattern.Length == 0 ? "*" : pattern.ToUpperInvariant());
        using var reader = _db.ExecuteReader($"SELECT name,size,attributes,created,accessed,written,changed,(SELECT size FROM allocations WHERE entry=entries.id) FROM entries WHERE parent={id} ORDER BY name");
        var entries = new List<FileInfo>();
        while (reader.Read())
        {
            token.ThrowIfCancellationRequested();
            if (matcher.Matches(reader.GetString(0)!.ToUpperInvariant()))
                entries.Add(Metadata(reader));
        }

        return entries;
    }

    private void Update(long id, SetInfoRequest request)
    {
        static long? Encode(FiletimeTimestamp? exact, DateTimeOffset? date)
        {
            if (exact.HasValue)
                return unchecked((long)Filetime.TimeToFiletime(exact.Value));

            return date?.ToFileTime();
        }

        var stat = Stat(id);
        var now = Now();
        var created = Encode(request.CreationTimestamp, request.CreationTime);
        var accessed = Encode(request.LastAccessTimestamp, request.LastAccessTime);
        var written = Encode(request.LastWriteTimestamp, request.LastWriteTime);
        var changed = Encode(request.ChangeTimestamp, request.ChangeTime);
        if (created is null && accessed is null && written is null && changed is null && request.Attributes is null && request.EndOfFile is null)
            return;

        changed ??= now;

        var attributes = request.Attributes ?? stat.Attributes;
        attributes = stat.IsDir ? attributes | DirectoryAttribute : attributes & ~DirectoryAttribute;

        using var transaction = new Transaction(_db);
        if (request.EndOfFile is long length)
        {
            RequireWritableFile(stat);
            Resize(id, length);
            written ??= now;
        }

        Execute($"""
            UPDATE entries SET attributes={(long)attributes},created=coalesce({created},created),accessed=coalesce({accessed},accessed),
            written=coalesce({written},written),changed={changed} WHERE id={id}
            """);
        transaction.Commit();
    }

    private sealed class Handle : IReadResultHandle, IFileIdentity, ISetInfoer, IFileAllocation, IRenamer, IRemoveAfterClose
    {
        private readonly SqliteBackend _backend;
        private readonly long _id;
        private readonly bool _append;
        private bool _closed;

        public object FileIdentity => _id;

        public Handle(SqliteBackend backend, long id, bool append)
        {
            _backend = backend;
            _id = id;
            _append = append;
        }

        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) => ReadWithResult(offset, buffer, cancellationToken).BytesRead;

        public HandleReadResult ReadWithResult(long offset, Span<byte> buffer, CancellationToken cancellationToken)
        {
            lock (_backend._gate)
            {
                Check(cancellationToken);
                return _backend.Read(_id, offset, buffer, cancellationToken);
            }
        }

        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken)
        {
            lock (_backend._gate)
            {
                Check(cancellationToken);
                return _backend.Write(_id, offset, buffer, _append, cancellationToken);
            }
        }

        public FileInfo Stat(CancellationToken cancellationToken)
        {
            lock (_backend._gate)
            {
                Check(cancellationToken);
                return _backend.Stat(_id);
            }
        }

        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken)
        {
            lock (_backend._gate)
            {
                Check(cancellationToken);
                return _backend.List(_id, pattern, cancellationToken);
            }
        }

        public void Flush(CancellationToken cancellationToken)
        {
            // Every successful mutation has already committed with synchronous=FULL.
            lock (_backend._gate)
                Check(cancellationToken);
        }

        public void SetInfo(SetInfoRequest request, CancellationToken cancellationToken)
        {
            lock (_backend._gate)
            {
                Check(cancellationToken);
                _backend.Update(_id, request);
            }
        }

        public void SetAllocationSize(long size, CancellationToken cancellationToken)
        {
            lock (_backend._gate)
            {
                Check(cancellationToken);
                _backend.SetAllocationSize(_id, size, cancellationToken);
            }
        }

        public void Rename(string newPath, bool replaceIfExists, CancellationToken cancellationToken)
        {
            lock (_backend._gate)
            {
                Check(cancellationToken);
                _backend.Rename(_id, newPath, replaceIfExists, cancellationToken);
            }
        }

        public void Close(CancellationToken cancellationToken)
        {
            lock (_backend._gate)
            {
                if (_closed)
                    return;

                cancellationToken.ThrowIfCancellationRequested();
                if (!_backend._disposed)
                {
                    if (_backend._opens[_id] == 1)
                    {
                        if (_backend.Number($"SELECT EXISTS(SELECT 1 FROM allocations WHERE entry={_id})") != 0)
                        {
                            using var transaction = new Transaction(_backend._db);
                            _backend.ReleaseAllocation(_id);
                            transaction.Commit();
                        }

                        _backend._opens.Remove(_id);
                    }
                    else
                    {
                        _backend._opens[_id]--;
                    }
                }

                _closed = true;
            }
        }

        public void RemoveAfterClose(CancellationToken cancellationToken)
        {
            lock (_backend._gate)
            {
                _backend.Check(cancellationToken);
                _backend.RemoveEntry(_id);
            }
        }

        private void Check(CancellationToken token)
        {
            _backend.Check(token);
            ObjectDisposedException.ThrowIf(_closed, this);
        }
    }
}
