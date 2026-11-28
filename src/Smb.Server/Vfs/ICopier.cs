namespace Smb.Server.Vfs;

public interface ICopier
{
    void CopyChunk(string sourcePath, long sourceOffset, long destinationOffset, long length, CancellationToken cancellationToken = default);
}