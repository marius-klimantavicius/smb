namespace Smb.Server.Vfs;

public interface IRemover
{
    void Remove(string path, CancellationToken cancellationToken = default);
}