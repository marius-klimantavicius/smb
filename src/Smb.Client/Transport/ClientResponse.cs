using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using Smb.Wire;

namespace Smb.Client;

internal readonly record struct ClientResponse
{
    public Header Header { get; init; }
    public ReadOnlyMemory<byte> Packet { get; init; }
    public int ReadLength { get; init; }
    public ushort BorrowedCredits { get; init; }

    internal ReadOnlyMemory<byte> Body => Packet.IsEmpty ? default : Packet[WireConstants.HeaderSize..];

    public ClientResponse(Header header, ReadOnlyMemory<byte> packet, int readLength = 0, ushort borrowedCredits = 0)
    {
        Header = header;
        Packet = packet;
        ReadLength = readLength;
        BorrowedCredits = borrowedCredits;
    }

    internal ReadOnlyMemory<byte> Accept(ushort command, bool admitOverflow = false)
    {
        if (Header.Command != command)
            ThrowUnexpectedCommand(command, Header.Command);

        var status = Header.Status;
        if (status != WireConstants.StatusSuccess && !(status == WireConstants.StatusMoreProcessingRequired && command == WireConstants.CmdSessionSetup) && !(status == ClientWire.BufferOverflow && command == WireConstants.CmdIoctl && admitOverflow))
            ThrowResponseError(in this, command, status);

        return Body;

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowUnexpectedCommand(ushort expected, ushort actual) => throw new SmbInvalidResponseException($"expected command: {expected}, got {actual}");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowResponseError(in ClientResponse response, ushort command, uint status) => throw status switch
        {
            WireConstants.StatusObjectNameCollision => new SmbAlreadyExistsException(status),
            WireConstants.StatusObjectNameNotFound or WireConstants.StatusObjectPathNotFound => new FileNotFoundException("file does not exist", new SmbResponseException(status)),
            WireConstants.StatusAccessDenied or ClientWire.CannotDelete => new UnauthorizedAccessException("permission denied", new SmbResponseException(status)),
            ClientWire.BufferOverflow when command is WireConstants.CmdQueryInfo or WireConstants.CmdRead || (command == WireConstants.CmdIoctl && response.Body.Length >= 48 && ClientWire.U16(response.Body.Span) == 49) =>
                new SmbResponseException(status),
            ClientWire.NotifyEnumDirectory when command == WireConstants.CmdChangeNotify => new SmbResponseException(status),
            _ => ClientWire.DecodeError(status, response.Body),
        };
    }
}