namespace Smb.Wire;

public struct LockElement
{
    public ulong Offset { get; set; }
    public ulong Length { get; set; }
    public uint Flags { get; set; }
}