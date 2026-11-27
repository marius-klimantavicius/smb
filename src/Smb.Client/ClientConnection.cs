using System.Buffers;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using Smb.Authentication;
using Smb.Cryptography;
using Smb.Transport;
using Smb.Wire;
using static Smb.Client.ClientFileWire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal sealed class ClientConnection : IAsyncDisposable
{
    private readonly DirectTcpConnection transport;
    private readonly SemaphoreSlim writeGate = new SemaphoreSlim(1);
    private readonly CancellationTokenSource ended = new CancellationTokenSource();
    private readonly ConcurrentDictionary<ulong, OutstandingRequest> pending = new ConcurrentDictionary<ulong, OutstandingRequest>();
    private readonly CreditAccount credits;
    private readonly Channel<OutstandingRequest>? handshakeReads;
    private readonly bool useNegotiatedFileOutputSizes;
    private readonly Task receiver;
    private readonly object disposeGate = new object();
    private Task? disposeTask;
    private Exception? terminalError;
    private ulong nextMessageId;
    private SmbSigner? signer;
    private SmbTransformCipher? encrypter;
    private SmbTransformCipher? decrypter;
    private bool authenticated;
    private ushort sessionFlags;

    internal ClientConnection(DirectTcpConnection transport, ushort maxCredits, bool leaveOpen = false,
        bool useNegotiatedFileOutputSizes = true)
    {
        this.transport = transport;
        this.useNegotiatedFileOutputSizes = useNegotiatedFileOutputSizes;
        credits = new CreditAccount(maxCredits);
        // Read only requested handshake frames on a borrowed stream so a failed dial can hand it back.
        if (leaveOpen)
            handshakeReads = Channel.CreateUnbounded<OutstandingRequest>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });
        receiver = ReceiveAsync();
    }

    internal NegotiatedParameters Parameters { get; private set; }
    internal ulong SessionId { get; private set; }
    internal bool IsGuest => (sessionFlags & SessionFlagIsGuest) != 0;
    internal bool EncryptData => (sessionFlags & SessionFlagEncryptData) != 0;

    internal async Task EstablishAsync(Negotiator negotiator, IAuthenticationInitiator mechanism, OperationCancellation token,
        Negotiator? configuredNegotiator = null)
    {
        var preauth = SmbPreauthentication.CreateClientHash();
        var specified = negotiator.SpecifiedDialect;
        ClientResponse response;
        while (true)
        {
            var packet = negotiator.CreateRequest(specified);
            response = await ExchangeAsync(CmdNegotiate, packet, token).ConfigureAwait(false);
            Parameters = negotiator.Decode(response.Accept(CmdNegotiate), specified);
            if ((ushort)Parameters.Dialect != DialectWildcard)
            {
                if (Parameters.UsePreauthentication)
                {
                    SmbPreauthentication.Update(preauth, packet);
                    SmbPreauthentication.Update(preauth, response.Packet.Span);
                }
                break;
            }

            configuredNegotiator?.RememberWildcardFallback(specified);
            specified = SmbDialect.Smb210;
        }

        // Negotiation is complete with no requests outstanding. The reference starts SESSION_SETUP at ID 1.
        nextMessageId = 1;
        var spnego = new SpnegoInitiator(mechanism);
        var initial = AuthenticationToken(spnego.Negotiate);
        var setup = CreateSetup(initial);
        response = await ExchangeAsync(CmdSessionSetup, setup, token,
            requestCredits: credits.InitialSessionSetupRequest())
            .ConfigureAwait(false);
        if (response.Header.Status != StatusMoreProcessingRequired)
            throw new SmbInvalidResponseException(
                $"expected status: {new SmbResponseException(StatusMoreProcessingRequired).Message}, got {new SmbResponseException(response.Header.Status).Message}");

        var challenge = ClientResponseWire.DecodeSessionSetup(response.Accept(CmdSessionSetup));
        SessionId = response.Header.SessionId;
        CheckSigningFlags(challenge.Flags);
        if (Parameters.UsePreauthentication)
        {
            SmbPreauthentication.Update(preauth, setup);
            SmbPreauthentication.Update(preauth, response.Packet.Span);
        }

        var authenticate = AuthenticationToken(() => spnego.Authenticate(challenge.Token.Span));
        setup = CreateSetup(authenticate);
        response = await ExchangeAsync(CmdSessionSetup, setup, token).ConfigureAwait(false);
        if (response.Header.SessionId != SessionId)
            throw new SmbInvalidResponseException($"expected session id: {SessionId}, got {response.Header.SessionId}");
        var final = ClientResponseWire.DecodeSessionSetup(response.Accept(CmdSessionSetup));
        sessionFlags = final.Flags;
        if (response.Header.Status != StatusSuccess)
            throw Broken("session setup response");

        CheckSigningFlags(sessionFlags);
        if (Parameters.UsePreauthentication)
            SmbPreauthentication.Update(preauth, setup);
        if ((sessionFlags & (SessionFlagIsGuest | SessionFlagIsNull)) == 0)
        {
            var key = spnego.SessionKey ?? throw new SmbInvalidResponseException("missing session key");
            try
            {
                CreateSecurity(key, preauth);
            }
            finally
            {
                if (mechanism is NtlmInitiator)
                    CryptographicOperations.ZeroMemory(key);
            }
            if ((response.Header.Flags & FlagSigned) != 0 &&
                !signer!.Verify(MemoryMarshal.AsMemory(response.Packet).Span))
                throw new SmbInvalidResponseException("unverified packet returned");
        }

        AuthenticationToken(() =>
        {
            spnego.Complete(final.Token.Span);
            return [];
        });
        Volatile.Write(ref authenticated, true);
        handshakeReads?.Writer.TryComplete();
    }

    internal int MaximumPayload(uint serverLimit)
    {
        const int windowsMaximum = 1024 * 1024;
        const int creditMaximum = 64 * 1024;
        if ((Parameters.Capabilities & CapLargeMTU) == 0)
            return (int)Math.Min(serverLimit, creditMaximum);
        return (int)Math.Min(serverLimit, windowsMaximum);
    }

    internal async ValueTask<ClientResponse> ExchangeAsync(ushort command, byte[] packet, OperationCancellation cancellation,
        uint treeId = 0, uint shareFlags = 0, ushort requestCredits = 0, int payloadSize = 0,
        Memory<byte> readBuffer = default, ReadOnlyMemory<byte> writeBuffer = default, SmbFile? requestHandle = null)
    {
        var token = cancellation.Token;
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(token, ended.Token);
        ushort borrowed = 0;
        OutstandingRequest? request = null;
        try
        {
            // The handshake and lifecycle commands charge one on the wire without borrowing from the local balance.
            if (command is not (CmdNegotiate or CmdSessionSetup or CmdTreeConnect or CmdTreeDisconnect or CmdLogoff or CmdClose))
                borrowed = await credits.LoanAsync(payloadSize, Parameters.Capabilities, operation.Token).ConfigureAwait(false);
            requestHandle?.ClearClosedFileId(command, packet.Body());
            var charge = Math.Max((ushort)1, borrowed);
            await writeGate.WaitAsync(operation.Token).ConfigureAwait(false);
            byte[] toSend;
            try
            {
                if (terminalError is { } error)
                    throw error;
                operation.Token.ThrowIfCancellationRequested();

                var payloadLimit = (uint)charge * CreditAccount.PayloadPerCredit;
                if (payloadSize > payloadLimit)
                    LimitPayloadToCharge(command, packet, payloadLimit);

                var header = new ClientRequestHeader(command, CreditCharge: charge,
                    Credit: credits.Request(requestCredits == 0 ? charge : requestCredits),
                    MessageId: nextMessageId, TreeId: treeId, SessionId: SessionId);
                header.EncodeAt(packet);
                toSend = writeBuffer.IsEmpty ? packet : AddWriteData(packet, writeBuffer.Span);

                if (Volatile.Read(ref authenticated))
                {
                    if (EncryptData || (shareFlags & ShareEncryptData) != 0)
                    {
                        if (encrypter is null)
                            throw new SmbInternalException("encryption was required, but no cipher was negotiated");
                        toSend = encrypter.Seal(toSend, SessionId);
                    }
                    else
                    {
                        signer?.SignClient(toSend);
                    }
                }

                request = new OutstandingRequest(header.MessageId, command, treeId, header.Credit, borrowed, readBuffer,
                    readBuffer.IsEmpty ? 0 : U32(packet.Body()[4..]));
                pending[header.MessageId] = request;
                nextMessageId += charge;
                if (command is CmdNegotiate or CmdSessionSetup)
                    handshakeReads?.Writer.TryWrite(request);
            }
            catch
            {
                writeGate.Release();
                throw;
            }

            // After handoff the connection owns this frame. The caller can cancel its wait
            // while the ordered sender finishes the frame and releases the next writer.
            if (await WriteRegisteredFrameAsync(toSend).WaitAsync(operation.Token).ConfigureAwait(false) is { } sendError)
            {
                CancelRequest(request, ended.Token);
                throw sendError;
            }
            return await request.Completion.Task.WaitAsync(operation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error) when (token.IsCancellationRequested)
        {
            if (request is not null)
                CancelRequest(request, token);
            throw cancellation.CreateException(error);
        }
        catch (OperationCanceledException) when (terminalError is { } error)
        {
            if (request is not null)
                CancelRequest(request, ended.Token);
            throw error;
        }
        catch (Exception error) when (terminalError is not null && error is not SmbTransportException)
        {
            if (request is not null)
                CancelRequest(request, ended.Token);
            throw terminalError;
        }
        finally
        {
            if (request is null && borrowed != 0)
                credits.Grant(borrowed, borrowed);
        }
    }

    internal void RefundFileLoan(ushort borrowed)
    {
        if (borrowed != 0)
            credits.Grant(borrowed, 0);
    }

    private async Task<Exception?> WriteRegisteredFrameAsync(byte[] frame)
    {
        try
        {
            await transport.WriteMessageAsync(frame, ended.Token).ConfigureAwait(false);
            return null;
        }
        catch (Exception error)
        {
            // Fail publishes the transport error to all waiting requests.
            Fail(ToTransportError(error));
            return terminalError;
        }
        finally
        {
            writeGate.Release();
        }
    }

    public ValueTask DisposeAsync()
    {
        lock (disposeGate)
            return new ValueTask(disposeTask ??= DisposeCoreAsync());
    }

    private async Task DisposeCoreAsync()
    {
        Fail(new SmbTransportException(new ObjectDisposedException(nameof(SmbSession))));
        try
        {
            await transport.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            await receiver.ConfigureAwait(false);
            await writeGate.WaitAsync().ConfigureAwait(false);
            try
            {
                signer?.Dispose();
                encrypter?.Dispose();
                decrypter?.Dispose();
            }
            finally
            {
                writeGate.Release();
            }
        }
    }

    private byte[] CreateSetup(ReadOnlySpan<byte> token) =>
        ClientRequestWire.EncodeSessionSetup(0, (byte)(Parameters.RequireSigning ? SigningRequired : SigningEnabled),
            Parameters.Capabilities & CapDFS, 0, 0, token);

    private void CheckSigningFlags(ushort flags)
    {
        if (!Parameters.RequireSigning)
            return;
        if ((flags & SessionFlagIsGuest) != 0)
            throw new SmbInvalidResponseException("guest account doesn't support signing");
        if ((flags & SessionFlagIsNull) != 0)
            throw new SmbInvalidResponseException("anonymous account doesn't support signing");
    }

    private void CreateSecurity(ReadOnlySpan<byte> sessionKey, ReadOnlySpan<byte> preauth)
    {
        if (Parameters.Dialect is SmbDialect.Smb202 or SmbDialect.Smb210)
        {
            signer = new SmbSigner(sessionKey, SmbSigningAlgorithm.HmacSha256);
            return;
        }

        var modern = Parameters.Dialect == SmbDialect.Smb311;
        var signingKey = modern ? SmbKeyDerivation.DeriveSmb311SigningKey(sessionKey, preauth)
            : SmbKeyDerivation.DeriveSigningKey(sessionKey);
        try
        {
            signer = new SmbSigner(signingKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signingKey);
        }

        if (Parameters.Cipher is { } cipher)
        {
            var clientKey = modern ? SmbKeyDerivation.DeriveSmb311ClientEncryptionKey(sessionKey, preauth)
                : SmbKeyDerivation.DeriveClientEncryptionKey(sessionKey);
            var serverKey = modern ? SmbKeyDerivation.DeriveSmb311ClientDecryptionKey(sessionKey, preauth)
                : SmbKeyDerivation.DeriveClientDecryptionKey(sessionKey);
            try
            {
                encrypter = new SmbTransformCipher(clientKey, cipher);
                decrypter = new SmbTransformCipher(serverKey, cipher);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(clientKey);
                CryptographicOperations.ZeroMemory(serverKey);
            }
        }
    }

    private static byte[] AuthenticationToken(Func<byte[]> exchange)
    {
        try
        {
            return exchange();
        }
        catch (Exception error) when (error is AuthenticationException or FormatException or InvalidOperationException)
        {
            throw new SmbInvalidResponseException(error.Message, error);
        }
    }

    private void LimitPayloadToCharge(ushort command, byte[] packet, uint limit)
    {
        var body = packet.Body();
        // Metadata and IOCTL inputs are indivisible.
        if (command == CmdSetInfo || (command == CmdIoctl && U32(body[28..]) > limit))
            throw new SmbInternalException($"request input exceeds the {limit}-byte window granted by the peer");

        if (useNegotiatedFileOutputSizes && command switch
            {
                CmdQueryDirectory => true,
                CmdQueryInfo => body[2] == InfoFile && body[3] == FileAllInformation,
                CmdIoctl => U32(body[4..]) == GetReparsePoint,
                _ => false
            })
            return;

        var lengthOffset = command switch
        {
            CmdRead or CmdWrite or CmdQueryInfo => 4,
            CmdQueryDirectory => 28,
            CmdIoctl => 44,
            _ => throw new InvalidOperationException("Only multi-credit operations can resize their payload.")
        };
        var length = body[lengthOffset..];
        Put32(length, Math.Min(U32(length), limit));
    }

    private static byte[] AddWriteData(byte[] packet, ReadOnlySpan<byte> data)
    {
        var size = (int)U32(packet.Body()[4..]);
        var outgoing = new byte[packet.Length + size];
        packet.CopyTo(outgoing, 0);
        data[..size].CopyTo(outgoing.AsSpan(packet.Length));
        return outgoing;
    }

    private async Task ReceiveAsync()
    {
        try
        {
            var handshake = handshakeReads?.Reader;
            OutstandingRequest? handshakeRequest = null;
            while (!ended.IsCancellationRequested)
            {
                if (handshake is not null && (handshakeRequest is null || handshakeRequest.Completion.Task.IsCompleted))
                {
                    handshakeRequest = null;
                    if (await handshake.WaitToReadAsync(ended.Token).ConfigureAwait(false))
                    {
                        handshake.TryRead(out handshakeRequest);
                        continue;
                    }
                    // Authentication succeeded. Receive normally for the lifetime of the session.
                    handshake = null;
                }

                using var frame = await transport.ReadRequiredMessageAsync(ended.Token,
                    static atStartOfPart => new SmbTransportException(
                        atStartOfPart ? SmbErrors.EndOfFile : SmbErrors.UnexpectedEndOfFile)).ConfigureAwait(false);

                var payload = frame.Payload;
                if (payload.IsSingleSegment)
                    ProcessFrame(payload.First, ownsPacket: false);
                else
                    ProcessFrame(payload.ToArray(), ownsPacket: true);
            }
        }
        catch (Exception error)
        {
            if (!ended.IsCancellationRequested)
                Fail(ToTransportError(error));
        }
    }

    private void ProcessFrame(ReadOnlyMemory<byte> bytes, bool ownsPacket)
    {
        var encrypted = !bytes.IsEmpty && bytes.Span[0] == 0xFD;
        var established = Volatile.Read(ref authenticated);
        if (encrypted)
        {
            if (!established || decrypter is null)
                return;

            try
            {
                bytes = decrypter.OpenClient(bytes.Span, SessionId);
                ownsPacket = true;
            }
            catch (Exception error) when (error is CryptographicException or InvalidDataException)
            {
                return;
            }
        }

        var packet = bytes;
        while (!packet.IsEmpty)
        {
            var header = new Header();
            try
            {
                header.Parse(packet.Span);
            }
            catch (WireFormatException)
            {
                return;
            }

            if (header.StructureSize != HeaderSize ||
                (header.NextCommand != 0 && (header.NextCommand < HeaderSize ||
                    (header.NextCommand & 7) != 0 || header.NextCommand > packet.Length - HeaderSize)))
                return;

            var length = header.NextCommand == 0 ? packet.Length : (int)header.NextCommand;
            var part = packet[..length];
            ProcessResponse(header, part, established, encrypted, ownsPacket);
            packet = packet[length..];
        }
    }

    private void ProcessResponse(Header header, ReadOnlyMemory<byte> packet, bool established, bool encrypted,
        bool ownsPacket)
    {
        if (!header.IsResponse || !pending.TryGetValue(header.MessageId, out var request))
            return;
        if (established && header.SessionId != SessionId)
            return;

        lock (request.Gate)
        {
            if (request.Completion.Task.IsCompleted)
                return;

            SmbInvalidResponseException? invalid = null;
            if (established)
            {
                if ((header.Flags & FlagSigned) != 0)
                {
                    // DirectTcpConnection owns the writable stream buffers for this frame.
                    if (signer is null || !signer.Verify(MemoryMarshal.AsMemory(packet).Span))
                        invalid = new SmbInvalidResponseException("unverified packet returned");
                }
                else if (Parameters.RequireSigning && !encrypted && signer is not null)
                {
                    invalid = new SmbInvalidResponseException("signing required");
                }

                if (request.AsyncId != 0 && header.AsyncId != request.AsyncId)
                    invalid ??= new SmbInvalidResponseException($"expected async id: {request.AsyncId}, got {header.AsyncId}");
                else if (request.TreeId != 0 && (header.Flags & FlagAsyncCommand) == 0 && header.TreeId != request.TreeId)
                    invalid ??= new SmbInvalidResponseException($"expected tree id: {request.TreeId}, got {header.TreeId}");
            }

            if (invalid is null && header.Status == StatusPending)
            {
                if (!request.ReceivedPending)
                {
                    request.RecordPending(header.AsyncId, header.Credit);
                    credits.Grant(header.Credit, request.RequestedCredits);
                }
                return;
            }

            if (!pending.TryRemove(header.MessageId, out _))
                return;

            if (invalid is not null)
            {
                credits.Grant(request.UnreturnedLoan, request.ReceivedPending ? (ushort)0 : request.RequestedCredits);
                request.Fail(invalid);
            }
            else
            {
                credits.Grant(header.Credit, request.RequestedCredits);
                request.Complete(header, packet, ownsPacket, credits);
            }
        }
    }

    private void CancelRequest(OutstandingRequest request, CancellationToken cancellationToken)
    {
        lock (request.Gate)
        {
            if (pending.TryRemove(request.MessageId, out _))
                credits.Grant(request.UnreturnedLoan, request.UnreturnedLoan);
            request.Cancel(cancellationToken);
        }
    }

    private void Fail(Exception error)
    {
        if (Interlocked.CompareExchange(ref terminalError, error, null) is not null)
            return;

        foreach (var entry in pending)
        {
            var request = entry.Value;
            lock (request.Gate)
            {
                if (pending.TryRemove(entry.Key, out _))
                    request.Fail(error);
            }
        }
        ended.Cancel();
    }

    private static Exception ToTransportError(Exception error) =>
        error is SmbTransportException ? error : new SmbTransportException(error);

    private sealed class OutstandingRequest(
        ulong messageId, ushort command, uint treeId, ushort requested, ushort borrowed, Memory<byte> readBuffer, uint readLength)
    {
        private readonly ushort borrowedCredits = borrowed;

        // A request's registry entry, credits, and borrowed caller buffer are retired under the same lock.
        internal object Gate { get; } = new object();
        internal ulong MessageId { get; } = messageId;
        internal uint TreeId { get; } = treeId;
        internal ushort RequestedCredits { get; } = requested;
        internal ushort UnreturnedLoan { get; private set; } = borrowed;
        internal bool ReceivedPending { get; private set; }
        internal ulong AsyncId { get; private set; }
        internal TaskCompletionSource<ClientResponse> Completion { get; } = new TaskCompletionSource<ClientResponse>(TaskCreationOptions.RunContinuationsAsynchronously);

        internal void RecordPending(ulong asyncId, ushort credits)
        {
            ReceivedPending = true;
            AsyncId = asyncId;
            UnreturnedLoan = (ushort)Math.Max(0, UnreturnedLoan - credits);
        }

        internal void Cancel(CancellationToken cancellationToken)
        {
            Completion.TrySetCanceled(cancellationToken);
            readBuffer = default;
            _ = Completion.Task.Exception;
        }

        internal void Fail(Exception error)
        {
            Completion.TrySetException(error);
            readBuffer = default;
        }

        internal void Complete(Header header, ReadOnlyMemory<byte> packet, bool ownsPacket, CreditAccount credits)
        {
            if (!readBuffer.IsEmpty && header.Command == command && header.Status == StatusSuccess)
            {
                try
                {
                    var data = ClientResponseWire.DecodeRead(packet[HeaderSize..]).Data;
                    if (data.Length > readLength)
                        throw Broken("read response");

                    data.CopyTo(readBuffer);
                    Completion.TrySetResult(new ClientResponse(header, default, data.Length, borrowedCredits));
                }
                catch (SmbInvalidResponseException error)
                {
                    credits.Grant(borrowedCredits, 0);
                    Completion.TrySetException(error);
                }
                finally
                {
                    readBuffer = default;
                }
            }
            else
            {
                // The pipe frame can be released as soon as this method returns.
                Completion.TrySetResult(new ClientResponse(header, ownsPacket ? packet : packet.ToArray(),
                    BorrowedCredits: borrowedCredits));
            }
        }
    }
}

internal sealed class CreditAccount(ushort maximum)
{
    internal const int PayloadPerCredit = 64 * 1024;
    private readonly object gate = new object();
    private readonly SemaphoreSlim available = new SemaphoreSlim(1, maximum);
    private ushort opening;

    internal ushort InitialSessionSetupRequest() => (ushort)(maximum - available.CurrentCount);

    internal async ValueTask<ushort> LoanAsync(int payloadSize, uint capabilities, CancellationToken token)
    {
        var demand = (capabilities & CapLargeMTU) == 0
            ? 1 : Math.Max(1, (payloadSize + PayloadPerCredit - 1) / PayloadPerCredit);

        await available.WaitAsync(token).ConfigureAwait(false);
        ushort charge = 1;
        while (charge < demand && available.Wait(0))
            charge++;
        return charge;
    }

    internal ushort Request(ushort charge)
    {
        lock (gate)
        {
            var requested = (ushort)Math.Min(ushort.MaxValue, charge + opening);
            opening = 0;
            return requested;
        }
    }

    internal void Grant(ushort granted, ushort requested)
    {
        lock (gate)
        {
            if (granted < requested)
                opening = (ushort)Math.Min(ushort.MaxValue, opening + requested - granted);

            var count = Math.Min(granted, maximum - available.CurrentCount);
            if (count != 0)
                available.Release(count);
        }
    }
}
