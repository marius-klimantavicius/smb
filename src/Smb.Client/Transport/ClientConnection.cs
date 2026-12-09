using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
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
    private readonly DirectTcpConnection _transport;
    private readonly SemaphoreSlim _writeGate = new SemaphoreSlim(1);
    private readonly CancellationTokenSource _ended = new CancellationTokenSource();
    private readonly ConcurrentDictionary<ulong, OutstandingRequest> _pending = new ConcurrentDictionary<ulong, OutstandingRequest>();
    private readonly CreditAccount _credits;
    private readonly Channel<OutstandingRequest>? _handshakeReads;
    private readonly bool _useNegotiatedFileOutputSizes;
    private readonly Task _receiver;
    private readonly object _disposeGate = new object();
    private Task? _disposeTask;
    private Exception? _terminalError;
    private ulong _nextMessageId;
    private SmbSigner? _signer;
    private SmbTransformCipher? _encrypter;
    private SmbTransformCipher? _decrypter;
    private bool _authenticated;
    private ushort _sessionFlags;

    internal NegotiatedParameters Parameters { get; private set; }
    internal ulong SessionId { get; private set; }
    internal bool IsGuest => (_sessionFlags & SessionFlagIsGuest) != 0;
    internal bool EncryptData => (_sessionFlags & SessionFlagEncryptData) != 0;
    internal bool IsClosed => _ended.IsCancellationRequested;

    internal ClientConnection(DirectTcpConnection transport, ushort maxCredits, bool leaveOpen = false, bool useNegotiatedFileOutputSizes = true)
    {
        _transport = transport;
        _useNegotiatedFileOutputSizes = useNegotiatedFileOutputSizes;
        _credits = new CreditAccount(maxCredits);

        // Read only requested handshake frames on a borrowed stream so a failed dial can hand it back.
        if (leaveOpen)
            _handshakeReads = Channel.CreateUnbounded<OutstandingRequest>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });

        _receiver = ReceiveAsync();
    }

    public ValueTask DisposeAsync()
    {
        lock (_disposeGate)
            return new ValueTask(_disposeTask ??= DisposeCoreAsync());
    }

    internal async Task EstablishAsync(Negotiator negotiator, IAuthenticationInitiator mechanism, OperationCancellation token, Negotiator? configuredNegotiator = null)
    {
        var preauth = await NegotiateAsync(negotiator, token, configuredNegotiator).ConfigureAwait(false);
        var spnego = new SpnegoInitiator(mechanism);
        var initial = await AuthenticationTokenAsync(spnego.NegotiateAsync(token.Token), token).ConfigureAwait(false);
        var setup = CreateSetup(initial);
        var response = await ExchangeAsync(CmdSessionSetup, setup, token, requestCredits: _credits.InitialSessionSetupRequest()).ConfigureAwait(false);
        var mutual = mechanism is IMutualAuthenticationInitiator;
        SessionId = response.Header.SessionId;
        if (response.Header.Status == StatusMoreProcessingRequired)
        {
            var challenge = ClientResponseWire.DecodeSessionSetup(response.Accept(CmdSessionSetup));
            CheckSigningFlags(challenge.Flags);
            if (Parameters.UsePreauthentication)
            {
                SmbPreauthentication.Update(preauth, setup);
                SmbPreauthentication.Update(preauth, response.Packet.Span);
            }

            var authenticate = await AuthenticationTokenAsync(spnego.AuthenticateAsync(challenge.Token, token.Token), token).ConfigureAwait(false);
            setup = CreateSetup(authenticate);
            response = await ExchangeAsync(CmdSessionSetup, setup, token).ConfigureAwait(false);
            if (response.Header.SessionId != SessionId)
                throw new SmbInvalidResponseException($"expected session id: {SessionId}, got {response.Header.SessionId}");
        }
        else if (!mutual)
        {
            throw new SmbInvalidResponseException($"expected status: {new SmbResponseException(StatusMoreProcessingRequired).Message}, got {new SmbResponseException(response.Header.Status).Message}");
        }

        var final = ClientResponseWire.DecodeSessionSetup(response.Accept(CmdSessionSetup));
        _sessionFlags = final.Flags;
        if (response.Header.Status != StatusSuccess)
            throw Broken("session setup response");

        if (mutual)
        {
            if ((_sessionFlags & (SessionFlagIsGuest | SessionFlagIsNull)) != 0)
                throw new SmbInvalidResponseException("Expected a mutually authenticated session.");
            if ((Parameters.RequireSigning || Parameters.Dialect == SmbDialect.Smb311) && (response.Header.Flags & FlagSigned) == 0)
                throw new SmbInvalidResponseException("Expected a signed session setup response.");

            // The acceptor's final token establishes the key used to verify this SMB response.
            await CompleteAuthenticationAsync().ConfigureAwait(false);
        }

        CheckSigningFlags(_sessionFlags);
        if (Parameters.UsePreauthentication)
            SmbPreauthentication.Update(preauth, setup);

        if ((_sessionFlags & (SessionFlagIsGuest | SessionFlagIsNull)) == 0)
        {
            var key = spnego.SessionKey ?? throw new SmbInvalidResponseException("missing session key");
            try
            {
                CreateSecurity(key, preauth);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }

            VerifySetupSignature(response);
        }

        if (!mutual)
            await CompleteAuthenticationAsync().ConfigureAwait(false);

        CompleteHandshake();

        async ValueTask CompleteAuthenticationAsync()
        {
            try
            {
                await spnego.CompleteAsync(final.Token, token.Token).ConfigureAwait(false);
            }
            catch (Exception error) when (TranslateAuthenticationError(error, token) is { } translated)
            {
                throw translated;
            }
        }
    }

    internal int MaximumPayload(uint serverLimit)
    {
        const int windowsMaximum = 1024 * 1024;
        const int creditMaximum = 64 * 1024;
        if ((Parameters.Capabilities & CapLargeMTU) == 0)
            return (int)Math.Min(serverLimit, creditMaximum);

        return (int)Math.Min(serverLimit, windowsMaximum);
    }

    internal async ValueTask<ClientResponse> ExchangeAsync(
        ushort command,
        byte[] packet,
        OperationCancellation cancellation,
        uint treeId = 0,
        uint shareFlags = 0,
        ushort requestCredits = 0,
        int payloadSize = 0,
        Memory<byte> readBuffer = default,
        ReadOnlyMemory<byte> writeBuffer = default,
        SmbFile? requestHandle = null,
        uint headerFlags = 0)
    {
        var token = cancellation.Token;
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(token, _ended.Token);
        ushort borrowed = 0;
        OutstandingRequest? request = null;

        try
        {
            // The handshake and lifecycle commands charge one on the wire without borrowing from the local balance.
            if (command is not (CmdNegotiate or CmdSessionSetup or CmdTreeConnect or CmdTreeDisconnect or CmdLogoff or CmdClose))
                borrowed = await _credits.LoanAsync(payloadSize, Parameters.Capabilities, operation.Token).ConfigureAwait(false);

            requestHandle?.ClearClosedFileId(command, packet.Body());

            var charge = Math.Max((ushort)1, borrowed);
            await _writeGate.WaitAsync(operation.Token).ConfigureAwait(false);
            byte[] toSend;

            try
            {
                if (_terminalError is { } error)
                    throw error;

                operation.Token.ThrowIfCancellationRequested();

                var payloadLimit = (uint)charge * CreditAccount.PayloadPerCredit;
                if (payloadSize > payloadLimit)
                    LimitPayloadToCharge(command, packet, payloadLimit);

                var header = new ClientRequestHeader(command, creditCharge: charge,
                    credit: _credits.Request(requestCredits == 0 ? charge : requestCredits),
                    flags: headerFlags, messageId: _nextMessageId, treeId: treeId, sessionId: SessionId);
                header.EncodeAt(packet);
                toSend = writeBuffer.IsEmpty ? packet : AddWriteData(packet, writeBuffer.Span);

                if (Volatile.Read(ref _authenticated))
                {
                    if (EncryptData || (shareFlags & ShareEncryptData) != 0)
                    {
                        if (_encrypter is null)
                            throw new SmbInternalException("encryption was required, but no cipher was negotiated");

                        toSend = _encrypter.Seal(toSend, SessionId);
                    }
                    else
                    {
                        _signer?.SignClient(toSend);
                    }
                }

                request = new OutstandingRequest(header.MessageId, command, treeId, header.Credit, borrowed, readBuffer, readBuffer.IsEmpty ? 0 : U32(packet.Body()[4..]));
                _pending[header.MessageId] = request;
                _nextMessageId += charge;
                if (command is CmdNegotiate or CmdSessionSetup)
                    _handshakeReads?.Writer.TryWrite(request);
            }
            catch
            {
                _writeGate.Release();
                throw;
            }

            // After handoff the connection owns this frame. The caller can cancel its wait
            // while the ordered sender finishes the frame and releases the next writer.
            if (await WriteRegisteredFrameAsync(toSend).WaitAsync(operation.Token).ConfigureAwait(false) is { } sendError)
            {
                CancelRequest(request, _ended.Token);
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
        catch (OperationCanceledException) when (_terminalError is { } error)
        {
            if (request is not null)
                CancelRequest(request, _ended.Token);

            throw error;
        }
        catch (Exception error) when (_terminalError is not null && error is not SmbTransportException)
        {
            if (request is not null)
                CancelRequest(request, _ended.Token);

            throw _terminalError;
        }
        finally
        {
            if (request is null && borrowed != 0)
                _credits.Grant(borrowed, borrowed);
        }
    }

    internal void RefundFileLoan(ushort borrowed)
    {
        if (borrowed != 0)
            _credits.Grant(borrowed, 0);
    }

    private async Task<Exception?> WriteRegisteredFrameAsync(byte[] frame)
    {
        try
        {
            await _transport.WriteMessageAsync(frame, _ended.Token).ConfigureAwait(false);
            return null;
        }
        catch (Exception error)
        {
            // Fail publishes the transport error to all waiting requests.
            Fail(ToTransportError(error));
            return _terminalError;
        }
        finally
        {
            _writeGate.Release();
        }
    }

    private async Task DisposeCoreAsync()
    {
        Fail(new SmbTransportException(new ObjectDisposedException(nameof(SmbSession))));
        try
        {
            await _transport.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            await _receiver.ConfigureAwait(false);
            await _writeGate.WaitAsync().ConfigureAwait(false);

            try
            {
                _signer?.Dispose();
                _encrypter?.Dispose();
                _decrypter?.Dispose();
            }
            finally
            {
                _writeGate.Release();
            }
        }
    }

    private async Task<byte[]> NegotiateAsync(Negotiator negotiator, OperationCancellation token, Negotiator? configuredNegotiator)
    {
        var preauth = SmbPreauthentication.CreateClientHash();
        var specified = negotiator.SpecifiedDialect;
        while (true)
        {
            var packet = negotiator.CreateRequest(specified);
            var response = await ExchangeAsync(CmdNegotiate, packet, token).ConfigureAwait(false);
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
        _nextMessageId = 1;

        return preauth;
    }

    private void VerifySetupSignature(ClientResponse response)
    {
        if ((response.Header.Flags & FlagSigned) != 0 && !_signer!.Verify(MemoryMarshal.AsMemory(response.Packet).Span))
            throw new SmbInvalidResponseException("unverified packet returned");
    }

    private void CompleteHandshake()
    {
        Volatile.Write(ref _authenticated, true);
        _handshakeReads?.Writer.TryComplete();
    }

    private byte[] CreateSetup(ReadOnlySpan<byte> token) => ClientRequestWire.EncodeSessionSetup(0, (byte)(Parameters.RequireSigning ? SigningRequired : SigningEnabled), Parameters.Capabilities & CapDFS, 0, 0, token);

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
            _signer = new SmbSigner(sessionKey, SmbSigningAlgorithm.HmacSha256);
            return;
        }

        var modern = Parameters.Dialect == SmbDialect.Smb311;
        var signingKey = modern ? SmbKeyDerivation.DeriveSmb311SigningKey(sessionKey, preauth) : SmbKeyDerivation.DeriveSigningKey(sessionKey);

        try
        {
            _signer = new SmbSigner(signingKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signingKey);
        }

        if (Parameters.Cipher is { } cipher)
        {
            var clientKey = modern ? SmbKeyDerivation.DeriveSmb311ClientEncryptionKey(sessionKey, preauth) : SmbKeyDerivation.DeriveClientEncryptionKey(sessionKey);
            var serverKey = modern ? SmbKeyDerivation.DeriveSmb311ClientDecryptionKey(sessionKey, preauth) : SmbKeyDerivation.DeriveClientDecryptionKey(sessionKey);

            try
            {
                _encrypter = new SmbTransformCipher(clientKey, cipher);
                _decrypter = new SmbTransformCipher(serverKey, cipher);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(clientKey);
                CryptographicOperations.ZeroMemory(serverKey);
            }
        }
    }

    private static async ValueTask<byte[]> AuthenticationTokenAsync(ValueTask<byte[]> exchange, OperationCancellation cancellation)
    {
        try
        {
            return await exchange.ConfigureAwait(false);
        }
        catch (Exception error) when (TranslateAuthenticationError(error, cancellation) is { } translated)
        {
            throw translated;
        }
    }

    private static Exception? TranslateAuthenticationError(Exception error, OperationCancellation cancellation) => error switch
    {
        OperationCanceledException canceled when cancellation.Token.IsCancellationRequested => cancellation.CreateException(canceled),
        AuthenticationException or FormatException or InvalidOperationException => new SmbInvalidResponseException(error.Message, error),
        _ => null,
    };

    private void LimitPayloadToCharge(ushort command, byte[] packet, uint limit)
    {
        var body = packet.Body();

        // Metadata and IOCTL inputs are indivisible.
        ThrowIfInputExceedsWindow(command, body, limit);

        if (_useNegotiatedFileOutputSizes && command switch { CmdQueryDirectory => true, CmdQueryInfo => body[2] == InfoFile && body[3] == FileAllInformation, CmdIoctl => U32(body[4..]) == GetReparsePoint, _ => false })
            return;

        var lengthOffset = command switch
        {
            CmdRead or CmdWrite or CmdQueryInfo => 4,
            CmdQueryDirectory => 28,
            CmdIoctl => 44,
            _ => throw new InvalidOperationException("Only multi-credit operations can resize their payload."),
        };
        var length = body[lengthOffset..];
        Put32(length, Math.Min(U32(length), limit));

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static void ThrowIfInputExceedsWindow(ushort command, ReadOnlySpan<byte> body, uint limit)
        {
            if (command == CmdSetInfo || (command == CmdIoctl && U32(body[28..]) > limit))
                ThrowInputTooLarge(limit);
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInputTooLarge(uint limit) => throw new SmbInternalException($"request input exceeds the {limit}-byte window granted by the peer");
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
            var handshake = _handshakeReads?.Reader;
            OutstandingRequest? handshakeRequest = null;
            while (!_ended.IsCancellationRequested)
            {
                if (handshake is not null && (handshakeRequest is null || handshakeRequest.Completion.Task.IsCompleted))
                {
                    handshakeRequest = null;
                    if (await handshake.WaitToReadAsync(_ended.Token).ConfigureAwait(false))
                    {
                        handshake.TryRead(out handshakeRequest);
                        continue;
                    }

                    // Authentication succeeded. Receive normally for the lifetime of the session.
                    handshake = null;
                }

                using var frame = await _transport.ReadRequiredMessageAsync(_ended.Token,
                    static atStartOfPart => new SmbTransportException(atStartOfPart ? SmbErrors.EndOfFile : SmbErrors.UnexpectedEndOfFile)).ConfigureAwait(false);

                var payload = frame.Payload;
                if (payload.IsSingleSegment)
                    ProcessFrame(payload.First, ownsPacket: false);
                else
                    ProcessFrame(payload.ToArray(), ownsPacket: true);
            }
        }
        catch (Exception error)
        {
            if (!_ended.IsCancellationRequested)
                Fail(ToTransportError(error));
        }
    }

    private void ProcessFrame(ReadOnlyMemory<byte> bytes, bool ownsPacket)
    {
        var encrypted = !bytes.IsEmpty && bytes.Span[0] == 0xFD;
        var established = Volatile.Read(ref _authenticated);
        if (encrypted)
        {
            if (!established || _decrypter is null)
                return;

            try
            {
                bytes = _decrypter.OpenClient(bytes.Span, SessionId);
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

            if (header.StructureSize != HeaderSize || (header.NextCommand != 0 && (header.NextCommand < HeaderSize || (header.NextCommand & 7) != 0 || header.NextCommand > packet.Length - HeaderSize)))
                return;

            var length = header.NextCommand == 0 ? packet.Length : (int)header.NextCommand;
            var part = packet[..length];
            ProcessResponse(header, part, established, encrypted, ownsPacket);
            packet = packet[length..];
        }
    }

    private void ProcessResponse(Header header, ReadOnlyMemory<byte> packet, bool established, bool encrypted, bool ownsPacket)
    {
        if (!header.IsResponse || !_pending.TryGetValue(header.MessageId, out var request))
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
                    if (_signer is null || !_signer.Verify(MemoryMarshal.AsMemory(packet).Span))
                        invalid = new SmbInvalidResponseException("unverified packet returned");
                }
                else if (Parameters.RequireSigning && !encrypted && _signer is not null)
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
                    _credits.Grant(header.Credit, request.RequestedCredits);
                }

                return;
            }

            if (!_pending.TryRemove(header.MessageId, out _))
                return;

            if (invalid is not null)
            {
                _credits.Grant(request.UnreturnedLoan, request.ReceivedPending ? (ushort)0 : request.RequestedCredits);
                request.Fail(invalid);
            }
            else
            {
                _credits.Grant(header.Credit, request.RequestedCredits);
                request.Complete(header, packet, ownsPacket, _credits);
            }
        }
    }

    private void CancelRequest(OutstandingRequest request, CancellationToken cancellationToken)
    {
        lock (request.Gate)
        {
            if (_pending.TryRemove(request.MessageId, out _))
                _credits.Grant(request.UnreturnedLoan, request.UnreturnedLoan);

            request.Cancel(cancellationToken);
        }
    }

    private void Fail(Exception error)
    {
        if (Interlocked.CompareExchange(ref _terminalError, error, null) is not null)
            return;

        foreach (var entry in _pending)
        {
            var request = entry.Value;
            lock (request.Gate)
            {
                if (_pending.TryRemove(entry.Key, out _))
                    request.Fail(error);
            }
        }

        _ended.Cancel();
    }

    private static Exception ToTransportError(Exception error) => error is SmbTransportException ? error : new SmbTransportException(error);

    private sealed class OutstandingRequest
    {
        private readonly ushort _command;
        private Memory<byte> _readBuffer;
        private readonly uint _readLength;

        private readonly ushort _borrowedCredits;

        // A request's registry entry, credits, and borrowed caller buffer are retired under the same lock.
        internal object Gate { get; }

        internal ulong MessageId { get; }
        internal uint TreeId { get; }
        internal ushort RequestedCredits { get; }
        internal ushort UnreturnedLoan { get; private set; }
        internal bool ReceivedPending { get; private set; }
        internal ulong AsyncId { get; private set; }
        internal TaskCompletionSource<ClientResponse> Completion { get; }

        public OutstandingRequest(ulong messageId, ushort command, uint treeId, ushort requested, ushort borrowed, Memory<byte> readBuffer, uint readLength)
        {
            _command = command;
            _readBuffer = readBuffer;
            _readLength = readLength;
            _borrowedCredits = borrowed;
            Gate = new object();
            MessageId = messageId;
            TreeId = treeId;
            RequestedCredits = requested;
            UnreturnedLoan = borrowed;
            Completion = new TaskCompletionSource<ClientResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        internal void RecordPending(ulong asyncId, ushort credits)
        {
            ReceivedPending = true;
            AsyncId = asyncId;
            UnreturnedLoan = (ushort)Math.Max(0, UnreturnedLoan - credits);
        }

        internal void Cancel(CancellationToken cancellationToken)
        {
            Completion.TrySetCanceled(cancellationToken);
            _readBuffer = default;
            _ = Completion.Task.Exception;
        }

        internal void Fail(Exception error)
        {
            Completion.TrySetException(error);
            _readBuffer = default;
        }

        internal void Complete(Header header, ReadOnlyMemory<byte> packet, bool ownsPacket, CreditAccount credits)
        {
            if (!_readBuffer.IsEmpty && header.Command == _command && header.Status == StatusSuccess)
            {
                try
                {
                    var data = ClientResponseWire.DecodeRead(packet[HeaderSize..]).Data;
                    if (data.Length > _readLength)
                        throw Broken("read response");

                    data.CopyTo(_readBuffer);
                    Completion.TrySetResult(new ClientResponse(header, default, data.Length, _borrowedCredits));
                }
                catch (SmbInvalidResponseException error)
                {
                    credits.Grant(_borrowedCredits, 0);
                    Completion.TrySetException(error);
                }
                finally
                {
                    _readBuffer = default;
                }
            }
            else
            {
                // The pipe frame can be released as soon as this method returns.
                Completion.TrySetResult(new ClientResponse(header, ownsPacket ? packet : packet.ToArray(), borrowedCredits: _borrowedCredits));
            }
        }
    }
}

internal sealed class CreditAccount
{
    internal const int PayloadPerCredit = 64 * 1024;

    private readonly ushort _maximum;
    private readonly object _gate = new object();
    private readonly SemaphoreSlim _available;
    private ushort _opening;

    public CreditAccount(ushort maximum)
    {
        _maximum = maximum;
        _available = new SemaphoreSlim(1, maximum);
    }

    internal ushort InitialSessionSetupRequest() => (ushort)(_maximum - _available.CurrentCount);

    internal async ValueTask<ushort> LoanAsync(int payloadSize, uint capabilities, CancellationToken token)
    {
        var demand = (capabilities & CapLargeMTU) == 0 ? 1 : Math.Max(1, (payloadSize + PayloadPerCredit - 1) / PayloadPerCredit);

        await _available.WaitAsync(token).ConfigureAwait(false);
        ushort charge = 1;
        while (charge < demand && _available.Wait(0))
            charge++;

        return charge;
    }

    internal ushort Request(ushort charge)
    {
        lock (_gate)
        {
            var requested = (ushort)Math.Min(ushort.MaxValue, charge + _opening);
            _opening = 0;
            return requested;
        }
    }

    internal void Grant(ushort granted, ushort requested)
    {
        lock (_gate)
        {
            if (granted < requested)
                _opening = (ushort)Math.Min(ushort.MaxValue, _opening + requested - granted);

            var count = Math.Min(granted, _maximum - _available.CurrentCount);
            if (count != 0)
                _available.Release(count);
        }
    }
}
