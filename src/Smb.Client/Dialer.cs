using System.Net;
using System.Net.Sockets;
using Smb.Authentication;
using Smb.Kerberos;
using Smb.Transport;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

/// <summary>Negotiates and authenticates one SMB session per Direct-TCP connection.</summary>
/// <remarks>Each dial or connect call captures the current options before awaiting the connection or peer.</remarks>
public sealed partial class Dialer
{
    private Negotiator _negotiator = new Negotiator();

    public ushort MaxCreditBalance { get; set; }

    /// <summary>Uses go-smb2 v1.1.0 output sizing for directory queries, full file stat and reparse point reads.</summary>
    /// <remarks>
    /// The default is <see langword="true"/>. These requests advertise the negotiated transaction limit
    /// (up to 1 MiB, or 64 KiB without large MTU), even when the credit charge covers fewer bytes.
    /// A peer can reject such a request with STATUS_INVALID_PARAMETER. Set this to <see langword="false"/>
    /// to cap the advertised output by the available credits as well.
    /// </remarks>
    public bool UseNegotiatedFileOutputSizes { get; set; } = true;

    /// <summary>Gets this dialer's negotiation options or replaces them with a copy of the supplied options.</summary>
    public Negotiator Negotiator
    {
        get => _negotiator;
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            _negotiator = value.Copy();
        }
    }

    public IAuthenticationInitiator? Initiator { get; set; }

    /// <summary>Uses the supplied client for mutual Kerberos authentication to the CIFS service on each host.</summary>
    /// <remarks>Set either this property or <see cref="Initiator"/>. The caller owns the client and keeps it
    /// available for the lifetime of sessions that may follow DFS referrals.</remarks>
    public KerberosClient? KerberosClient { get; set; }

    /// <summary>Creates a fresh authentication initiator for a server named in a DFS referral.</summary>
    /// <remarks>The client disposes the returned initiator if it implements <see cref="IDisposable"/>.
    /// When omitted, the target uses this dialer's NTLM credentials or Kerberos client.</remarks>
    public Func<string, IAuthenticationInitiator>? DfsTargetInitiatorFactory { get; set; }

    public Task<SmbSession> ConnectAsync(string host, int port = 445, CancellationToken cancellationToken = default) => ConnectCoreAsync(host, port, cancellationToken);

    /// <summary>Opens a TCP socket and authenticates using the given deadline context.</summary>
    public Task<SmbSession> ConnectWithDeadlineAsync(string host, SmbDeadline deadline, int port = 445) => ConnectCoreAsync(host, port, GetDeadlineContext(deadline));

    /// <summary>Authenticates on an established TCP socket.</summary>
    /// <remarks>After validation, the dial owns the socket and closes it on failure or cancellation.
    /// The returned session owns the socket on success.</remarks>
    public Task<SmbSession> DialAsync(Socket socket, CancellationToken cancellationToken = default) => DialSocketAsync(socket, cancellationToken);

    /// <summary>Authenticates on an established TCP socket using the given deadline context.</summary>
    /// <inheritdoc cref="DialAsync(Socket, CancellationToken)" path="/remarks"/>
    public Task<SmbSession> DialWithDeadlineAsync(Socket socket, SmbDeadline deadline) => DialSocketAsync(socket, GetDeadlineContext(deadline));

    /// <summary>Authenticates on a duplex stream carrying Direct-TCP framing.</summary>
    /// <remarks>After validation, the dial owns the stream unless <paramref name="leaveOpen"/> is true.
    /// An owned stream closes on failure or cancellation and belongs to the returned session on success.
    /// With <paramref name="leaveOpen"/> set, a failed dial leaves the stream open and releases its reader
    /// before returning. The dial may already have consumed bytes from an in-flight SMB frame.</remarks>
    public Task<SmbSession> DialAsync(Stream stream, string serverName, bool leaveOpen = false, CancellationToken cancellationToken = default) => DialStreamAsync(stream, serverName, leaveOpen, cancellationToken);

    /// <summary>Authenticates on a duplex Direct-TCP stream using the given deadline context.</summary>
    /// <inheritdoc cref="DialAsync(Stream, string, bool, CancellationToken)" path="/remarks"/>
    public Task<SmbSession> DialWithDeadlineAsync(Stream stream, string serverName, SmbDeadline deadline, bool leaveOpen = false) => DialStreamAsync(stream, serverName, leaveOpen, GetDeadlineContext(deadline));

    private async Task<SmbSession> ConnectCoreAsync(string host, int port, OperationCancellation cancellation)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        return await ConnectCoreAsync(host, port, cancellation, CaptureSettings()).ConfigureAwait(false);
    }

    private static async Task<SmbSession> ConnectCoreAsync(string host, int port, OperationCancellation cancellation, DialSettings settings)
    {
        var socket = await ConnectSocketAsync(host, port, cancellation).ConfigureAwait(false);
        try
        {
            return await DialConnectedSocketAsync(socket, settings, cancellation, host).ConfigureAwait(false);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static async Task<Socket> ConnectSocketAsync(string host, int port, OperationCancellation cancellation)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            try
            {
                await socket.ConnectAsync(host, port, cancellation.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException exception)
            {
                throw cancellation.CreateException(exception);
            }
            catch (SocketException exception)
            {
                throw new SmbTransportException(exception);
            }

            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private Task<SmbSession> DialSocketAsync(Socket socket, OperationCancellation cancellation)
    {
        ArgumentNullException.ThrowIfNull(socket);
        return DialConnectedSocketAsync(socket, CaptureSettings(), cancellation);
    }

    private static Task<SmbSession> DialConnectedSocketAsync(Socket socket, DialSettings settings, OperationCancellation cancellation, string? host = null)
    {
        var endpoint = socket.RemoteEndPoint;
        if (endpoint is IPEndPoint { Address.IsIPv4MappedToIPv6: true } mapped)
            endpoint = new IPEndPoint(mapped.Address.MapToIPv4(), mapped.Port);

        var server = endpoint?.ToString() ?? throw new ArgumentException("The socket must already be connected.", nameof(socket));
        var address = endpoint as IPEndPoint;
        return DialCoreAsync(new DirectTcpConnection(socket, DirectTcpRole.Client), server, host ?? address?.Address.ToString() ?? server, address?.Port ?? 445, settings, cancellation);
    }

    private Task<SmbSession> DialStreamAsync(Stream stream, string serverName, bool leaveOpen, OperationCancellation cancellation)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentException.ThrowIfNullOrEmpty(serverName);

        var settings = CaptureSettings();
        return DialCoreAsync(new DirectTcpConnection(stream, DirectTcpRole.Client, leaveOpen), serverName, serverName, 445, settings, cancellation, leaveOpen);
    }

    private static OperationCancellation GetDeadlineContext(SmbDeadline deadline)
    {
        ArgumentNullException.ThrowIfNull(deadline);
        return deadline.Context;
    }

    private DialSettings CaptureSettings()
    {
        var initiator = Initiator;
        var kerberos = KerberosClient;
        if (initiator is null && kerberos is null)
            throw new SmbInternalException("Initiator is empty");
        if (initiator is not null && kerberos is not null)
            throw new SmbInternalException("Specify either Initiator or KerberosClient.");

        var maxCredits = MaxCreditBalance;
        var configured = _negotiator;
        var options = configured.Copy();
        Negotiator.ValidateDialect(options.SpecifiedDialect);
        return new DialSettings(maxCredits == 0 ? (ushort)128 : maxCredits, UseNegotiatedFileOutputSizes, options, configured, initiator, kerberos, DfsTargetInitiatorFactory);
    }

    private static async Task<SmbSession> DialCoreAsync(DirectTcpConnection transport, string serverName, string dfsHost, int port, DialSettings settings, OperationCancellation cancellation, bool leaveOpen = false)
    {
        var connection = new ClientConnection(transport, settings.MaxCredits, leaveOpen: leaveOpen, useNegotiatedFileOutputSizes: settings.UseNegotiatedFileOutputSizes);
        NtlmInitiator? credentials = null;

        try
        {
            using var ntlm = (settings.Initiator as NtlmInitiator)?.Clone();
            if (settings.DfsTargetInitiatorFactory is null)
                credentials = ntlm?.Clone();

            await settings.EstablishAsync(connection, dfsHost, ntlm ?? settings.Initiator, cancellation, settings.ConfiguredNegotiator).ConfigureAwait(false);

            // ReSharper disable once AccessToDisposedClosure
            var dfs = new SmbDfsSession(connection, dfsHost, credentials, (host, token) => ConnectDfsTargetAsync(host, port, settings, credentials, token));
            var treeServerName = (connection.Parameters.Capabilities & CapDFS) != 0 ? dfsHost : serverName;
            return new SmbSession(connection, treeServerName, default, dfs);
        }
        catch
        {
            credentials?.Dispose();
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<ClientConnection> ConnectDfsTargetAsync(string host, int port, DialSettings settings, NtlmInitiator? credentials, OperationCancellation cancellation)
    {
        var initiator = settings.DfsTargetInitiatorFactory?.Invoke(host) ?? credentials?.Clone();
        if (initiator is null && settings.KerberosClient is null)
            throw new SmbInternalException("A DFS target requires a fresh authentication initiator.");

        using var disposable = initiator as IDisposable;
        var socket = await ConnectSocketAsync(host, port, cancellation).ConfigureAwait(false);
        var transport = new DirectTcpConnection(socket, DirectTcpRole.Client);
        var connection = new ClientConnection(transport, settings.MaxCredits, useNegotiatedFileOutputSizes: settings.UseNegotiatedFileOutputSizes);

        try
        {
            await settings.EstablishAsync(connection, host, initiator, cancellation).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private readonly record struct DialSettings
    {
        public ushort MaxCredits { get; init; }
        public bool UseNegotiatedFileOutputSizes { get; init; }
        public Negotiator Negotiator { get; init; }
        public Negotiator ConfiguredNegotiator { get; init; }
        public IAuthenticationInitiator? Initiator { get; init; }
        public KerberosClient? KerberosClient { get; init; }
        public Func<string, IAuthenticationInitiator>? DfsTargetInitiatorFactory { get; init; }

        public DialSettings(
            ushort maxCredits,
            bool useNegotiatedFileOutputSizes,
            Negotiator negotiator,
            Negotiator configuredNegotiator,
            IAuthenticationInitiator? initiator,
            KerberosClient? kerberosClient,
            Func<string, IAuthenticationInitiator>? dfsTargetInitiatorFactory)
        {
            MaxCredits = maxCredits;
            UseNegotiatedFileOutputSizes = useNegotiatedFileOutputSizes;
            Negotiator = negotiator;
            ConfiguredNegotiator = configuredNegotiator;
            Initiator = initiator;
            KerberosClient = kerberosClient;
            DfsTargetInitiatorFactory = dfsTargetInitiatorFactory;
        }

        internal Task EstablishAsync(ClientConnection connection, string host, IAuthenticationInitiator? initiator, OperationCancellation cancellation, Negotiator? configuredNegotiator = null) =>
            initiator is null
                ? connection.EstablishKerberosAsync(Negotiator, KerberosClient!, host, cancellation, configuredNegotiator)
                : connection.EstablishAsync(Negotiator, initiator, cancellation, configuredNegotiator);
    }
}
