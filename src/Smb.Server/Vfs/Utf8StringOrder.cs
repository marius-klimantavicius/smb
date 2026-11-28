namespace Smb.Server.Vfs;

internal static class Utf8StringOrder
{
    internal static int Compare(string left, string right)
    {
        var prefixLength = left.AsSpan().CommonPrefixLength(right);
        if (prefixLength < left.Length && prefixLength < right.Length)
        {
            var leftChar = left[prefixLength];
            var rightChar = right[prefixLength];
            if (!char.IsSurrogate(leftChar) && !char.IsSurrogate(rightChar))
                return leftChar - rightChar;
        }

        // A shared high surrogate may pair with a low surrogate on either side.
        if (prefixLength > 0 && char.IsHighSurrogate(left[prefixLength - 1]))
        {
            prefixLength--;
        }
        else if (prefixLength == left.Length || prefixLength == right.Length)
        {
            return left.Length.CompareTo(right.Length);
        }

        // Scalar order matches UTF-8 byte order. The rune iterator replaces
        // each unpaired surrogate with U+FFFD, just like Encoding.UTF8.
        var leftRunes = left.AsSpan(prefixLength).EnumerateRunes();
        var rightRunes = right.AsSpan(prefixLength).EnumerateRunes();
        while (leftRunes.MoveNext())
        {
            if (!rightRunes.MoveNext())
                return 1;

            var comparison = leftRunes.Current.CompareTo(rightRunes.Current);
            if (comparison != 0)
                return comparison;
        }

        return rightRunes.MoveNext() ? -1 : 0;
    }
}
