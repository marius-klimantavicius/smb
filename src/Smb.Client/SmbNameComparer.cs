namespace Smb.Client;

internal sealed class SmbNameComparer : IComparer<string>
{
    internal static SmbNameComparer Instance { get; } = new SmbNameComparer();

    public int Compare(string? left, string? right)
    {
        if (left is null || right is null)
            return left is null ? right is null ? 0 : -1 : 1;

        var a = left.EnumerateRunes();
        var b = right.EnumerateRunes();
        while (a.MoveNext())
        {
            if (!b.MoveNext())
                return 1;

            var difference = a.Current.Value.CompareTo(b.Current.Value);
            if (difference != 0)
                return difference;
        }

        return b.MoveNext() ? -1 : 0;
    }
}