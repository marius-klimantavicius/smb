namespace Smb.Server;

[Flags]
public enum ChangeNotifyFilter : uint
{
    FileName = 0x00000001,
    DirectoryName = 0x00000002,
    Attributes = 0x00000004,
    Size = 0x00000008,
    LastWrite = 0x00000010,
    LastAccess = 0x00000020,
    Creation = 0x00000040,
    ExtendedAttributes = 0x00000080,
    Security = 0x00000100,
}