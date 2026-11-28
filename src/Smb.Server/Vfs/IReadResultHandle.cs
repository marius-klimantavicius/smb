namespace Smb.Server.Vfs;

/// <summary>A handle that can distinguish a short or empty read from end of file.</summary>
public interface IReadResultHandle : IHandle
{
    HandleReadResult ReadWithResult(long offset, Span<byte> buffer, CancellationToken cancellationToken = default);
}