namespace Smb.Server.Vfs;

public interface IShare
{
    string Name { get; }
    IBackend Backend { get; }
}