using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;

namespace Smb.Kerberos;

public interface IKdcTransport
{
    ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> request, CancellationToken cancellationToken = default);
}

public sealed class KdcTransport : IKdcTransport
{
    private const int MaximumMessageSize = 16 * 1024 * 1024;
    private const int MaximumUdpReplySize = 4 * 1024;

    private readonly KerberosConfiguration _configuration;
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(5);

    public KdcTransport(KerberosConfiguration configuration)
    {
        _configuration = configuration;
    }

    public async ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> request, CancellationToken cancellationToken = default)
    {
        var udpLimit = _configuration.Defaults.UdpPreferenceLimit;
        if (udpLimit == 1)
            return CheckKdcError(await SendAsync(realm, request, tcp: true, cancellationToken).ConfigureAwait(false));

        var firstTcp = request.Length > udpLimit;
        try
        {
            return CheckKdcError(await SendAsync(realm, request, firstTcp, cancellationToken).ConfigureAwait(false));
        }
        catch (KerberosException ex) when (!firstTcp && ex.Code == KerberosErrorCode.ResponseTooBig || ex.Code == KerberosErrorCode.Generic && ex.ProtocolError is null)
        {
            return CheckKdcError(await SendAsync(realm, request, !firstTcp, cancellationToken).ConfigureAwait(false));
        }
    }

    internal async ValueTask<byte[]> ExchangePasswordAsync(string realm, ReadOnlyMemory<byte> request,
        bool tcp, CancellationToken cancellationToken)
    {
        var endpoints = await _configuration.GetPasswordEndpointsAsync(realm, tcp, cancellationToken).ConfigureAwait(false);
        return await ExchangeEndpointsAsync(endpoints, request, tcp, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<byte[]> SendAsync(string realm, ReadOnlyMemory<byte> request, bool tcp, CancellationToken cancellationToken)
    {
        var endpoints = await _configuration.GetKdcEndpointsAsync(realm, tcp, cancellationToken).ConfigureAwait(false);
        return await ExchangeEndpointsAsync(endpoints, request, tcp, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<byte[]> ExchangeEndpointsAsync(IReadOnlyList<KerberosEndpoint> endpoints, ReadOnlyMemory<byte> request,
        bool tcp, CancellationToken cancellationToken)
    {
        Exception? error = null;
        foreach (var endpoint in endpoints)
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(Timeout);
            try
            {
                return tcp
                    ? await SendTcpAsync(endpoint, request, timeout.Token).ConfigureAwait(false)
                    : await SendUdpAsync(endpoint, request, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is SocketException or IOException ||
                ex is OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
                error = ex;
            }
        }
        throw new KerberosException(KerberosErrorCode.Generic, $"The Kerberos server did not reply over {(tcp ? "TCP" : "UDP")}.", error);
    }

    private static async Task<byte[]> SendTcpAsync(KerberosEndpoint endpoint, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(endpoint.Host, endpoint.Port, cancellationToken).ConfigureAwait(false);
        return await LengthPrefixedExchange.ExchangeAsync(client.GetStream(), request, 4, MaximumMessageSize,
            cancellationToken).ConfigureAwait(false);
    }

    private static async Task<byte[]> SendUdpAsync(KerberosEndpoint endpoint, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
    {
        var addresses = await Dns.GetHostAddressesAsync(endpoint.Host, cancellationToken).ConfigureAwait(false);
        foreach (var address in addresses)
        {
            using var udp = new UdpClient(address.AddressFamily);
            udp.Connect(address, endpoint.Port);
            await udp.SendAsync(request, cancellationToken).ConfigureAwait(false);
            var reply = new byte[MaximumUdpReplySize];
            var received = await udp.Client.ReceiveAsync(reply, SocketFlags.None, cancellationToken).ConfigureAwait(false);
            if (received > 0)
                return received == reply.Length ? reply : reply[..received];
        }
        throw new IOException("No reply data from the Kerberos server.");
    }

    private static byte[] CheckKdcError(byte[] message)
    {
        if (!message.AsSpan().StartsWith(new byte[] { 0x7E }))
            return message;
        KerberosErrorMessage error;
        try { error = KerberosErrorMessage.Decode(message); }
        catch (Exception exception) when (exception is AsnContentException or KerberosException or OverflowException)
        {
            return message;
        }
        throw error.ToException();
    }
}
