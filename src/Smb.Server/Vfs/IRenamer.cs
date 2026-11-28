namespace Smb.Server.Vfs;

public interface IRenamer
{
    void Rename(string newPath, bool replaceIfExists, CancellationToken cancellationToken = default);
}