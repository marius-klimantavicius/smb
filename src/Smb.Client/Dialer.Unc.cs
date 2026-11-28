using System.Globalization;
using System.Net;
using Smb.Shared;

namespace Smb.Client;

public sealed partial class Dialer
{
    internal IReadOnlyList<(string Host, int Port)> DnsResolvers { get; set; } = [];

    /// <summary>Opens a file or directory by UNC path, discovering DFS namespace servers when needed.</summary>
    /// <remarks>The returned handle owns its SMB connections. Dispose it after use.</remarks>
    public async Task<SmbFile> OpenUncAsync(string uncPath, int port = 445, CancellationToken cancellationToken = default)
    {
        var path = ParseUnc(uncPath);
        var (session, share) = await ConnectUncAsync(path, port, cancellationToken,
            (connection, discovered) => discovered
                ? connection.MountReferredRootAsync(path.TreePath, cancellationToken)
                : connection.MountAsync(path.TreePath, cancellationToken)).ConfigureAwait(false);
        try
        {
            var file = await share.OpenAsync(path.RelativePath, cancellationToken).ConfigureAwait(false);
            file.OwnedSession = session;
            return file;
        }
        catch
        {
            await session.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Gets the ordered UNC root targets offered to this client for the namespace containing the path.</summary>
    public async Task<IReadOnlyList<string>> GetDfsRootTargetsAsync(string uncPath, int port = 445,
        CancellationToken cancellationToken = default)
    {
        var path = ParseUnc(uncPath);
        var (session, referral) = await ConnectUncAsync(path, port, cancellationToken,
            (connection, _) => connection.QueryRootAsync(path.TreePath, cancellationToken)).ConfigureAwait(false);
        await session.DisposeAsync().ConfigureAwait(false);
        return referral.Targets.Select(target => SmbPath.CombineRoot(target.TreePath, target.RelativePath)).ToArray();
    }

    private async Task<(SmbSession Session, T Result)> ConnectUncAsync<T>(DfsPath path, int port, CancellationToken token,
        Func<SmbSession, bool, Task<T>> resolve)
    {
        var settings = CaptureSettings();
        var controllers = await DiscoverControllersAsync(path.Host, token).ConfigureAwait(false);
        foreach (var controller in controllers)
        {
            try
            {
                var factory = settings.DfsTargetInitiatorFactory;
                var initiator = factory?.Invoke(controller);
                using var disposable = initiator as IDisposable;
                var options = initiator is null ? settings : settings with { Initiator = initiator };
                return await ConnectAndResolveAsync(controller, options, discovered: true).ConfigureAwait(false);
            }
            catch (Exception error) when (error is SmbTransportException || SmbDfsSession.IsMissingReferral(error) ||
                error is SmbResponseException response && SmbDfsSession.IsUnavailable(response))
            {
                // Try the next controller. The UNC host can also serve an ordinary share directly.
            }
        }
        return await ConnectAndResolveAsync(path.Host, settings, discovered: false).ConfigureAwait(false);

        async Task<(SmbSession, T)> ConnectAndResolveAsync(string host, DialSettings options, bool discovered)
        {
            var session = await ConnectCoreAsync(host, port, token, options).ConfigureAwait(false);
            try
            {
                return (session, await resolve(session, discovered).ConfigureAwait(false));
            }
            catch
            {
                await session.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
    }

    private async Task<IEnumerable<string>> DiscoverControllersAsync(string host, CancellationToken token)
    {
        if (IPAddress.TryParse(host, out _))
            return [];
        var domain = new IdnMapping().GetAscii(host.TrimEnd('.'));
        try
        {
            var (_, records) = await DnsSrvLookup.QueryAsync($"_ldap._tcp.dc._msdcs.{domain}", DnsResolvers, token)
                .ConfigureAwait(false);
            return records.Select(record => record.Host).Distinct(StringComparer.OrdinalIgnoreCase);
        }
        catch (IOException)
        {
            // Direct SMB also works with hosts-file names and when SRV queries are unavailable.
            token.ThrowIfCancellationRequested();
            return [];
        }
    }

    private static DfsPath ParseUnc(string uncPath)
    {
        var path = SmbPath.Normalize(uncPath);
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            try
            {
                return DfsPath.Parse(path);
            }
            catch (SmbInvalidResponseException error)
            {
                throw new ArgumentException(@"Expected \\host\share with an optional relative path.", nameof(uncPath), error);
            }
        }
        throw new ArgumentException(@"Expected \\host\share with an optional relative path.", nameof(uncPath));
    }
}
