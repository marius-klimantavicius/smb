using System.Collections.Concurrent;
using static Smb.Client.ClientDfsWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal sealed class SmbDfsMount
{
    private const int MaxReferrals = 8;

    private readonly SmbDfsSession _session;
    private readonly SmbTree _root;
    private readonly string _namespacePath;
    private readonly string _rootRelativePath;
    private readonly ConcurrentDictionary<string, DfsReferral> _referrals = new ConcurrentDictionary<string, DfsReferral>(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, SmbTree> _trees = new Dictionary<string, SmbTree>(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _treeGate = new SemaphoreSlim(1);

    internal string Path { get; }

    internal SmbDfsMount(SmbDfsSession session, SmbTree root, string path, string namespacePath, string rootRelativePath)
    {
        _session = session;
        _root = root;
        Path = path;
        _namespacePath = namespacePath;
        _rootRelativePath = rootRelativePath;
    }

    internal Task<SmbFile> OpenAsync(string name, Func<SmbTree, string, Task<SmbFile>> open,
        OperationCancellation cancellation)
    {
        var relativePath = SmbPath.CombineRoot(_rootRelativePath, name);
        return _root.DisconnectState == SmbTree.State.Mounted
            ? OpenOnPathAsync(_root, SmbPath.CombineRoot(_namespacePath, name), relativePath, open, cancellation, 0)
            : open(_root, relativePath);
    }

    internal async Task DisconnectAsync(OperationCancellation cancellation)
    {
        await WaitForTreeGateAsync(cancellation).ConfigureAwait(false);
        try
        {
            foreach (var tree in _trees.Values)
            {
                if (tree.DisconnectState == SmbTree.State.Mounted && !tree.Connection.IsClosed)
                {
                    var share = new SmbShare(tree, cancellation);
                    await share.UnmountAsync().ConfigureAwait(false);
                }
            }
            _trees.Clear();
            _referrals.Clear();
        }
        finally
        {
            _treeGate.Release();
        }
    }

    private async Task<SmbFile> OpenOnPathAsync(SmbTree tree, string path, string relativePath,
        Func<SmbTree, string, Task<SmbFile>> open, OperationCancellation cancellation, int depth)
    {
        var referral = FindReferral(path);
        if (referral is null)
        {
            try
            {
                return await open(tree, relativePath).ConfigureAwait(false);
            }
            catch (SmbResponseException error) when (error.Status == PathNotCovered && (tree.IsDfs || tree == _root))
            {
                referral = await _session.GetReferralAsync(tree.Connection, tree.Host, path, cancellation)
                    .ConfigureAwait(false);
                if (referral.ExpiresAt > Environment.TickCount64)
                    _referrals[referral.Prefix] = referral;
            }
        }
        return await OpenReferralAsync(referral, path, open, cancellation, depth).ConfigureAwait(false);
    }

    private async Task<SmbFile> OpenReferralAsync(DfsReferral referral, string path,
        Func<SmbTree, string, Task<SmbFile>> open, OperationCancellation cancellation, int depth)
    {
        if (depth >= MaxReferrals)
            throw new SmbInternalException("Too many levels of DFS referrals.");

        Exception? failure = null;
        var suffix = path[referral.Prefix.Length..].TrimStart('\\');
        foreach (var target in referral.Targets)
        {
            var relativePath = SmbPath.CombineRoot(target.RelativePath, suffix);
            var targetName = SmbPath.CombineRoot(target.TreePath[1..], relativePath);
            SmbTree? tree = null;
            DfsReferral? root = null;
            try
            {
                var connection = await _session.GetServerAsync(target.Host, cancellation).ConfigureAwait(false);
                try
                {
                    tree = await GetTreeAsync(connection, target, cancellation).ConfigureAwait(false);
                }
                catch (Exception error) when (referral.IsInterlink && SmbDfsSession.CanQueryRoot(error))
                {
                    // An interlink can name a domain whose controller answers referrals but cannot mount the root.
                }
                if (referral.IsInterlink && tree?.IsDfs != true)
                {
                    root = await _session.GetReferralAsync(connection, target.Host, target.TreePath[1..], cancellation)
                        .ConfigureAwait(false);
                }
            }
            catch (SmbTransportException error)
            {
                failure = error;
                continue;
            }
            catch (Exception error) when (SmbDfsSession.CanQueryRoot(error) || SmbDfsSession.IsMissingReferral(error) ||
                error is SmbResponseException response && SmbDfsSession.IsUnavailable(response))
            {
                failure = error;
                continue;
            }

            try
            {
                if (root is not null)
                    return await OpenReferralAsync(root, targetName, open, cancellation, depth + 1).ConfigureAwait(false);
                if (tree!.IsDfs)
                    return await OpenOnPathAsync(tree, targetName, relativePath, open, cancellation, depth + 1)
                        .ConfigureAwait(false);
                return await open(tree, relativePath).ConfigureAwait(false);
            }
            catch (SmbResponseException error) when (SmbDfsSession.IsUnavailable(error))
            {
                failure = error;
            }
        }
        throw failure ?? new SmbResponseException(StatusObjectPathNotFound);
    }

    private DfsReferral? FindReferral(string path)
    {
        for (var end = path.Length; end > 0; end = path.LastIndexOf('\\', end - 1))
        {
            if (!_referrals.TryGetValue(path[..end], out var referral))
                continue;
            if (referral.ExpiresAt > Environment.TickCount64)
                return referral;
            _referrals.TryRemove(new KeyValuePair<string, DfsReferral>(referral.Prefix, referral));
        }
        return null;
    }

    private async Task<SmbTree> GetTreeAsync(ClientConnection connection, DfsPath target,
        OperationCancellation cancellation)
    {
        await WaitForTreeGateAsync(cancellation).ConfigureAwait(false);
        try
        {
            if (_root.DisconnectState != SmbTree.State.Mounted)
                throw new SmbResponseException(StatusNetworkNameDeleted) { IsLocalTreeDisposal = true };
            if (connection == _root.Connection &&
                target.TreePath.AsSpan(1).Equals(_root.DfsPath, StringComparison.OrdinalIgnoreCase))
                return _root;
            if (_trees.TryGetValue(target.TreePath, out var tree) && tree.Connection == connection)
                return tree;

            tree = await SmbSession.ConnectTreeAsync(connection, target.TreePath, target.Host, cancellation)
                .ConfigureAwait(false);
            _trees[target.TreePath] = tree;
            return tree;
        }
        finally
        {
            _treeGate.Release();
        }
    }

    private async Task WaitForTreeGateAsync(OperationCancellation cancellation)
    {
        try
        {
            await _treeGate.WaitAsync(cancellation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error)
        {
            throw cancellation.CreateException(error);
        }
    }
}
