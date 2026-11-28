namespace Smb.Server.Vfs;

public sealed class ObjectNameCollisionException : IOException
{
    public ObjectNameCollisionException(string path) : base($"The path '{path}' already exists.") { }
}