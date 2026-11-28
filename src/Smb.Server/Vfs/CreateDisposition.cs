namespace Smb.Server.Vfs;

public enum CreateDisposition : uint
{
    Supersede,
    Open,
    Create,
    OpenIf,
    Overwrite,
    OverwriteIf,
}