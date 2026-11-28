namespace Smb.Server.Vfs;

public interface IMkdirer
{
    void Mkdir(string path, CancellationToken cancellationToken = default);
}