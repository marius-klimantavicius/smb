namespace Smb.Server.Vfs;

/// <summary>Changes reserved file space. Shrinking below EOF truncates the file.</summary>
public interface IFileAllocation
{
    void SetAllocationSize(long size, CancellationToken cancellationToken = default);
}
