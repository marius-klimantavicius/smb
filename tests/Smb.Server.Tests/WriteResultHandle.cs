using Smb.Server.Vfs;
using FileInfo = Smb.Server.Vfs.FileInfo;

internal sealed class WriteResultHandle : IHandle
{
    // READ exposes eight data bytes followed by the number of backend callbacks.
    private readonly byte[] _file = "........\0"u8.ToArray();
    private bool _returnZero = true;
    private bool _failAfterPrefix = true;

    internal AggregateException PartialError { get; } = new AggregateException(new EndOfStreamException(), new FileNotFoundException());

    public FileInfo Stat(CancellationToken cancellationToken)
    {
        _file[^1]++;
        return new FileInfo("write-results", _file.Length, false, 0, default, default, default, default);
    }

    public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken)
    {
        _file[^1]++;
        if (offset == 2 && _returnZero)
        {
            _returnZero = false;
            return 0;
        }

        if (offset == 4 && _failAfterPrefix)
        {
            _failAfterPrefix = false;
            _file[4] = buffer[0];
            throw new HandleIoException(1, PartialError);
        }

        if (offset == 5 && buffer.Length > 1)
        {
            _file[5] = buffer[0];

            // ERROR_DISK_FULL on Windows, ENOSPC on Unix.
            var hresult = OperatingSystem.IsWindows() ? unchecked((int)0x80070070) : 28;
            throw new HandleIoException(1, new IOException("No space left on device.", hresult));
        }

        if (offset == 6)
            throw new EndOfStreamException();
        if (offset == 0)
            buffer = buffer[..Math.Min(2, buffer.Length)];

        buffer.CopyTo(_file.AsSpan((int)offset));
        return buffer.Length;
    }

    public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken)
    {
        _file[^1]++;

        var remaining = _file.AsSpan((int)offset);
        var count = Math.Min(remaining.Length, buffer.Length);
        remaining[..count].CopyTo(buffer);
        return count;
    }

    public void Close(CancellationToken cancellationToken) => _file[^1]++;
    public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken)
    {
        _file[^1]++;
        return [];
    }
}
