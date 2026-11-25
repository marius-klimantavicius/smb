namespace Smb.Client;

/// <summary>Describes the capacity and allocation unit geometry of an SMB filesystem.</summary>
public interface ISmbFileSystemInfo
{
    /// <summary>Gets the number of bytes per sector.</summary>
    ulong BlockSize { get; }

    /// <summary>Gets the number of sectors per allocation unit.</summary>
    ulong FragmentSize { get; }

    /// <summary>Gets the total number of allocation units on the volume.</summary>
    ulong TotalBlockCount { get; }

    /// <summary>Gets the actual number of free allocation units on the volume.</summary>
    ulong FreeBlockCount { get; }

    /// <summary>Gets the number of allocation units available to the caller.</summary>
    ulong AvailableBlockCount { get; }
}
