namespace Smb.Client;

internal readonly record struct ClientSymbolicLinkError
{
    public uint SymbolicLinkLength { get; init; }
    public uint SymbolicLinkErrorTag { get; init; }
    public uint ReparseTag { get; init; }
    public ushort ReparseDataLength { get; init; }
    public ushort UnparsedPathLength { get; init; }
    public ClientLinkNames Names { get; init; }

    public ClientSymbolicLinkError(uint symbolicLinkLength, uint symbolicLinkErrorTag, uint reparseTag, ushort reparseDataLength, ushort unparsedPathLength, ClientLinkNames names)
    {
        SymbolicLinkLength = symbolicLinkLength;
        SymbolicLinkErrorTag = symbolicLinkErrorTag;
        ReparseTag = reparseTag;
        ReparseDataLength = reparseDataLength;
        UnparsedPathLength = unparsedPathLength;
        Names = names;
    }

    internal (string Parsed, string Unparsed) SplitPath(string path)
    {
        var count = UnparsedPathLength / 2;
        if (count > path.Length)
            return ("", "");

        return (path[..(path.Length - count)], path[(path.Length - count)..]);
    }
}