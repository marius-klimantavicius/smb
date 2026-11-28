namespace Smb.Client;

internal readonly record struct ClientLinkNames
{
    public ushort SubstituteNameOffset { get; init; }
    public ushort SubstituteNameLength { get; init; }
    public ushort PrintNameOffset { get; init; }
    public ushort PrintNameLength { get; init; }
    public uint Flags { get; init; }
    public string SubstituteName { get; init; }
    public string PrintName { get; init; }

    public ClientLinkNames(ushort substituteNameOffset, ushort substituteNameLength, ushort printNameOffset, ushort printNameLength, uint flags, string substituteName, string printName)
    {
        SubstituteNameOffset = substituteNameOffset;
        SubstituteNameLength = substituteNameLength;
        PrintNameOffset = printNameOffset;
        PrintNameLength = printNameLength;
        Flags = flags;
        SubstituteName = substituteName;
        PrintName = printName;
    }
}