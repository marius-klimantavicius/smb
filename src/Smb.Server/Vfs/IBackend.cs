namespace Smb.Server.Vfs;

public interface IBackend
{
    IHandle Open(OpenOptions options, CancellationToken cancellationToken = default);
}