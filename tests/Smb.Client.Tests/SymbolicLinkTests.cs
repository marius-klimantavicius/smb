using System.Globalization;
using Smb.Client;
using static Smb.Client.ClientFileWire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestCreateSymbolicLinkAsync(CancellationToken token)
    {
        const string linkPath = "link";
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "symlink-targets.tsv")))
        {
            if (line.StartsWith('#'))
                continue;

            string[] row = line.Split('\t');
            string target = row[0];
            Task symlink = share.CreateSymbolicLinkAsync(target, linkPath, token);
            Message create = await peer.ReceiveAsync(CmdCreate, token);
            ClientCreateRequest open = ClientRequestWire.DecodeCreate(create.Body);
            if (open.Name != linkPath || open.DesiredAccess != (FileWriteAttributes | DeleteAccess) ||
                open.FileAttributes != AttributeReparsePoint || open.ShareAccess != ShareReadWrite ||
                open.CreateDisposition != FileCreate || open.CreateOptions != OpenReparsePoint)
                throw new InvalidOperationException($"Unexpected symlink CREATE for target '{target}'.");
            await peer.RespondCreateAsync(create, token, size: 0, attributes: FileAttributes.ReparsePoint);

            Message ioctl = await peer.ReceiveAsync(CmdIoctl, token);
            ClientIoctlRequest request = ClientRequestWire.DecodeIoctl(ioctl.Body);
            if (request.ControlCode != SetReparsePoint || request.Flags != 1 || request.FileId != Peer.FileId ||
                request.MaxInputResponse != 0 || request.OutputCount != 0 || request.MaxOutputResponse != 0)
                throw new InvalidOperationException($"Unexpected symlink IOCTL for target '{target}'.");
            CheckSymlinkRecord(request.Input.Span, row);
            await peer.RespondAsync(ioctl,
                ClientResponseWire.EncodeIoctl(request.ControlCode, request.FileId, request.Flags, null, null), token);
            await peer.RespondCloseAsync(token);
            await symlink;
        }

        Task invalid = share.CreateSymbolicLinkAsync("C:", linkPath, token);
        Task disconnect = share.UnmountAsync(token);
        Message tree = await peer.ReceiveAsync(CmdTreeDisconnect, token);
        await peer.RespondAsync(tree, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);
        await disconnect;
        try
        {
            await invalid;
        }
        catch (ArgumentException error) when (error.ParamName == "target" && error.Message == "invalid argument" && SmbFileErrors.IsInvalidArgument(error))
        {
            return;
        }
        throw new InvalidOperationException("Expected an argument error for the bare ASCII drive prefix.");
    }

    private static void CheckSymlinkRecord(ReadOnlySpan<byte> record, string[] row)
    {
        int length = record.Length - 8;
        if (record.Length < 20 || U32(record) != ClientErrorWire.SymlinkTag || U16(record[4..]) != length)
            throw new InvalidOperationException($"Expected a symbolic link reparse record for target '{row[0]}'.");

        ClientLinkNames names = ClientErrorWire.ReadLinkNames(record[8..], length, "symbolic link reparse record");
        uint flags = uint.Parse(row[3], CultureInfo.InvariantCulture);
        if (names.SubstituteName != row[1] || names.PrintName != row[2] || names.Flags != flags)
            throw new InvalidOperationException($"Target '{row[0]}' encoded substitute '{names.SubstituteName}', " +
                $"print name '{names.PrintName}', and flags {names.Flags}. Expected '{row[1]}', '{row[2]}', and {flags}.");
    }
}
