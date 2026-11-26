using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Smb.Authentication;
using Smb.Client;
using Smb.Transport;
using Smb.Wire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private enum DialOutcome { RejectNegotiate, RejectSetup, CancelBeforeDial, CancelNegotiate, CancelSetup, MissingInitiator, UnsupportedDialect }

    private static async Task TestDialTransportOwnershipAsync(CancellationToken guard)
    {
        foreach (DialOutcome outcome in Enum.GetValues<DialOutcome>())
        {
            await CheckDialTransportAsync(outcome, useSocket: false, leaveOpen: true, guard);
            await CheckDialTransportAsync(outcome, useSocket: false, leaveOpen: false, guard);
            await CheckDialTransportAsync(outcome, useSocket: true, leaveOpen: false, guard);
        }

        using var initiator = new NtlmInitiator("local", "synthetic", "FIXTURE");
        var dialer = new Dialer { Initiator = initiator, Negotiator = new() { SpecifiedDialect = (SmbDialect)1 } };
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        await ExpectDialErrorAsync(dialer.ConnectAsync("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, guard),
            DialOutcome.UnsupportedDialect, guard, guard);
        if (listener.Pending())
            throw new InvalidOperationException("An unsupported dialect opened a TCP connection.");

        dialer.Negotiator.SpecifiedDialect = SmbDialect.Smb210;
        var (socket, server) = await Peer.OpenPairAsync(guard);
        await using var peer = server;
        using var stream = new NetworkStream(socket, ownsSocket: true);
        Task<SmbSession> dial = dialer.DialAsync(stream, "loopback", leaveOpen: true, cancellationToken: guard);
        await Peer.CompleteHandshakeAsync(peer, guard);
        await using SmbSession session = await dial;
        Task logoff = session.LogoffAsync(guard);
        Message request = await Peer.ReceiveAsync(peer, CmdLogoff, guard);
        await Peer.RespondAsync(peer, request, ClientResponseWire.EncodeEmpty(CmdLogoff), guard);
        await logoff;
        await CheckDialSentinelAsync(peer.UnderlyingStream!, stream, "after LOGOFF"u8.ToArray(), guard);
    }

    private static async Task CheckDialTransportAsync(DialOutcome outcome, bool useSocket, bool leaveOpen, CancellationToken guard)
    {
        var (socket, server) = await Peer.OpenPairAsync(guard);
        using var clientSocket = socket;
        await using var peer = server;
        using var stream = useSocket ? null : new NetworkStream(socket, ownsSocket: true);
        Stream peerStream = server.UnderlyingStream!;

        using var initiator = new NtlmInitiator("local", "synthetic", "FIXTURE");
        var dialer = new Dialer
        {
            Initiator = outcome == DialOutcome.MissingInitiator ? null : initiator,
            Negotiator = new() { SpecifiedDialect = outcome == DialOutcome.UnsupportedDialect ? (SmbDialect)1 : SmbDialect.Smb210 }
        };
        using var cancel = new CancellationTokenSource();
        if (outcome == DialOutcome.CancelBeforeDial)
            cancel.Cancel();

        bool invalid = outcome is DialOutcome.MissingInitiator or DialOutcome.UnsupportedDialect;
        byte[] queued = "queued bytes"u8.ToArray();
        if (invalid)
            await peerStream.WriteAsync(queued, guard);

        // Wrap the call to capture both synchronous validation and the asynchronous handshake result.
        async Task<SmbSession> DialAsync() => (stream, leaveOpen) switch
        {
            (null, _) => await dialer.DialAsync(socket, cancel.Token),
            (_, true) => await dialer.DialAsync(stream, "loopback", leaveOpen: true, cancellationToken: cancel.Token),
            _ => await dialer.DialAsync(stream, "loopback", cancellationToken: cancel.Token)
        };

        Task<SmbSession> dial = DialAsync();
        if (!invalid && outcome != DialOutcome.CancelBeforeDial)
        {
            Message request = await Peer.ReceiveAsync(peer, CmdNegotiate, guard);
            if (outcome is DialOutcome.RejectSetup or DialOutcome.CancelSetup)
            {
                byte[] parameters = ClientResponseWire.EncodeNegotiate(
                    new(SigningEnabled, DialectSMB21, 0, default, CapLargeMTU,
                        Peer.MaxPayload, Peer.MaxPayload, Peer.MaxPayload, default, default, 0, 0, 0, default, default), null);
                await Peer.RespondAsync(peer, request, parameters, guard);
                request = await Peer.ReceiveAsync(peer, CmdSessionSetup, guard);
            }

            if (outcome is DialOutcome.CancelNegotiate or DialOutcome.CancelSetup)
            {
                cancel.Cancel();
            }
            else
            {
                uint status = outcome == DialOutcome.RejectNegotiate ? StatusNotSupported : StatusLogonFailure;
                byte[] response = Peer.EncodeResponse(request, ClientErrorWire.EncodeError(null), status);
                if (leaveOpen)
                {
                    // Queue ordinary bytes with the rejection so the next header read would consume them.
                    byte[] wire = new byte[DirectTcpConnection.HeaderLength + response.Length + queued.Length];
                    BinaryPrimitives.WriteUInt32BigEndian(wire, (uint)response.Length);
                    response.CopyTo(wire, DirectTcpConnection.HeaderLength);
                    queued.CopyTo(wire, DirectTcpConnection.HeaderLength + response.Length);
                    await peerStream.WriteAsync(wire, guard);
                }
                else
                {
                    await peer.WriteMessageAsync(response, guard);
                }
            }
        }

        await ExpectDialErrorAsync(dial, outcome, cancel.Token, guard);
        if (invalid || leaveOpen)
        {
            using var socketStream = useSocket ? new NetworkStream(socket, ownsSocket: false) : null;
            Stream caller = stream ?? socketStream!;
            byte[] afterReturn = "after return"u8.ToArray();
            await peerStream.WriteAsync(afterReturn, guard);
            if (invalid || outcome is DialOutcome.RejectNegotiate or DialOutcome.RejectSetup)
                await ReadDialSentinelAsync(caller, queued, guard);
            await ReadDialSentinelAsync(caller, afterReturn, guard);
            await CheckDialSentinelAsync(caller, peerStream, "caller write"u8.ToArray(), guard);
        }
        else
        {
            if (!socket.SafeHandle.IsClosed || (stream is not null && (stream.CanRead || stream.CanWrite)))
                throw new InvalidOperationException($"{outcome} returned before disposing the owned transport.");
            using DirectTcpFrame? extra = await peer.ReadMessageAsync(guard);
            if (extra is not null)
                throw new InvalidOperationException($"{outcome} sent another SMB request before closing.");
        }
    }

    private static async Task ExpectDialErrorAsync(Task<SmbSession> dial, DialOutcome outcome,
        CancellationToken cancellation, CancellationToken guard)
    {
        try
        {
            await using SmbSession unexpected = await dial.WaitAsync(guard);
        }
        catch (SmbContextException error) when (outcome is DialOutcome.CancelBeforeDial or DialOutcome.CancelNegotiate or DialOutcome.CancelSetup &&
            !error.IsTimeout && error.CancellationToken == cancellation && ReferenceEquals(error.Cause, SmbContextException.Canceled))
        {
            return;
        }
        catch (SmbResponseException error) when (outcome == DialOutcome.RejectNegotiate && error.Status == StatusNotSupported)
        {
            return;
        }
        catch (SmbInvalidResponseException error) when (outcome == DialOutcome.RejectSetup &&
            error.RawMessage == $"expected status: {new SmbResponseException(StatusMoreProcessingRequired).Message}, got {new SmbResponseException(StatusLogonFailure).Message}")
        {
            return;
        }
        catch (SmbInternalException error) when ((outcome, error.RawMessage) is
            (DialOutcome.MissingInitiator, "Initiator is empty") or (DialOutcome.UnsupportedDialect, "unsupported dialect specified"))
        {
            return;
        }
        throw new InvalidOperationException($"Expected the dial to end with {outcome}.");
    }

    private static async Task CheckDialSentinelAsync(Stream writer, Stream reader, byte[] sentinel, CancellationToken guard)
    {
        await writer.WriteAsync(sentinel, guard);
        await ReadDialSentinelAsync(reader, sentinel, guard);
    }

    private static async Task ReadDialSentinelAsync(Stream reader, byte[] sentinel, CancellationToken guard)
    {
        byte[] received = new byte[sentinel.Length];
        await reader.ReadExactlyAsync(received, guard);
        if (!received.AsSpan().SequenceEqual(sentinel))
            throw new InvalidOperationException($"The caller received {Convert.ToHexString(received)} instead of {Convert.ToHexString(sentinel)}.");
    }
}
