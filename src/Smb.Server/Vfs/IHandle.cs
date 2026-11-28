using System.Text;
using System.Text.Unicode;

namespace Smb.Server.Vfs;

public interface IHandle
{
    int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken = default);
    int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken = default);
    void Close(CancellationToken cancellationToken = default);
    FileInfo Stat(CancellationToken cancellationToken = default);

    /// <summary>Enumerates directory entries matching the supplied search pattern.</summary>
    /// <remarks>QUERY_DIRECTORY can retain and resume the enumerator across requests. Restart, reopen,
    /// and handle teardown dispose the previous enumerator.</remarks>
    IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken = default);

    /// <summary>Flushes buffered file data to backing storage when the handle supports it.</summary>
    void Flush(CancellationToken cancellationToken = default) { }

    /// <summary>Enumerates using the supplied pattern bytes, including non-UTF-8 filename bytes on Linux.</summary>
    /// <remarks>The default implementation forwards valid UTF-8 patterns to the text overload.</remarks>
    IEnumerable<FileInfo> EnumerateBytes(ReadOnlySpan<byte> pattern, CancellationToken cancellationToken = default) =>
        Utf8.IsValid(pattern) ? Enumerate(Encoding.UTF8.GetString(pattern), cancellationToken) : throw new NotSupportedException("This handle accepts only valid UTF-8 search patterns.");
}