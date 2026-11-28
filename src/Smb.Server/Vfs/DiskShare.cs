namespace Smb.Server.Vfs;

public sealed record DiskShare : IShare
{
    public string Name { get; init; }
    public IBackend Backend { get; init; }

    public DiskShare(string name, IBackend backend)
    {
        Name = name;
        Backend = backend;
    }
}