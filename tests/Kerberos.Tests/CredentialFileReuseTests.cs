using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;

internal static class CredentialFileReuseTests
{
    internal static void Run(byte[] keytabFixture, byte[] cacheFixture)
    {
        CheckKeytab(keytabFixture);
        CheckCache(cacheFixture);
    }

    private static void CheckKeytab(byte[] fixture)
    {
        Keytab keytab = Keytab.Decode(fixture);
        IReadOnlyList<KeytabEntry> entries = keytab.Entries;
        KeytabEntry first = entries[0];
        Check(entries.Count == 12);

        byte[] input = fixture.ToArray();
        keytab.Unmarshal(input);
        Check(entries.Count == 24 && ReferenceEquals(first, entries[0]));
        KeytabEntry repeated = entries[12];
        Check(repeated.Principal.Matches(first.Principal) && repeated.KeyVersion == first.KeyVersion);
        Array.Clear(input);
        Check(repeated.Key.Value.AsSpan().SequenceEqual(first.Key.Value));
        Check(!ReferenceEquals(first.Key.Value, repeated.Key.Value));
        var (key, _) = keytab.GetEncryptionKey(first.Principal, first.Realm, first.KeyVersion, first.Key.Type);
        Check(key.Value.AsSpan().SequenceEqual(first.Key.Value));
        key.Value[0] ^= 1;
        Check(key.Value[0] != first.Key.Value[0]);
        Check(Keytab.Decode(fixture).Entries.Count == 12);

        byte[] expected = [.. fixture, .. fixture.AsSpan(2)];
        Check(keytab.Encode().AsSpan().SequenceEqual(expected));
        CheckWriter(keytab, expected);

        ExpectFormatError(() => keytab.Unmarshal(new byte[] { 4, 1 }));
        Check(keytab.Version == 2 && entries.Count == 24);
        ExpectFormatError(() => keytab.Unmarshal(new byte[] { 5, 3 }));
        Check(keytab.Version == 3 && entries.Count == 24);
        byte[] broken = [.. fixture, 0, 0, 0, 10];
        ExpectFormatError(() => keytab.Unmarshal(broken));
        Check(keytab.Version == 2 && entries.Count == 36);

        // AddEntry retains its original count even after another file changes the keytab version.
        var mixed = new Keytab();
        DateTimeOffset time = DateTimeOffset.FromUnixTimeSeconds(1_600_000_000);
        mixed.AddEntry("first", "R", "fixture-password", time, 1, EncryptionType.Rc4Hmac);
        mixed.Unmarshal(new byte[] { 5, 1, 0, 0, 0, 0 });
        mixed.AddEntry("second", "R", "fixture-password", time, 2, EncryptionType.Rc4Hmac);
        Check(mixed.Version == 1 && ReadRecordCounts(mixed.Encode()).SequenceEqual(new[] { 1, 2 }));
        mixed.Unmarshal(fixture);
        Check(mixed.Version == 2 && mixed.Entries.Count == 14);
        Check(ReadRecordCounts(mixed.Encode()).Take(2).SequenceEqual(new[] { 1, 2 }));

        IReadOnlyList<KeytabEntry> view = mixed.Entries;
        (mixed.MutableEntries[0], mixed.MutableEntries[1]) = (view[1], view[0]);
        Check(view[0].QualifiedPrincipalName == "second@R" && view[0].PrincipalComponentCount == 2);
        Check(view[1].QualifiedPrincipalName == "first@R" && view[1].PrincipalComponentCount == 1);
        Check(ReadRecordCounts(mixed.Encode()).Take(2).SequenceEqual(new[] { 2, 1 }));

        var versionOne = new Keytab(1);
        versionOne.AddEntry("svc//名@input", "R@ONE", "fixture-password", time, 3, EncryptionType.Rc4Hmac);
        KeytabEntry added = versionOne.Entries.Single();
        Check(added.QualifiedPrincipalName == "svc//名@R@ONE" && added.PrincipalComponentCount == 4);
        KeytabEntry decoded = Keytab.Decode(versionOne.Encode()).Entries.Single();
        Check(decoded.QualifiedPrincipalName == added.QualifiedPrincipalName && decoded.PrincipalComponentCount == 3);

        mixed.MutableEntries.Clear();
        mixed.MutableEntries.Add(decoded with
        {
            Realm = "",
            Principal = new(PrincipalNameType.Principal, "edited//名/"),
            PrincipalComponentCount = 4
        });
        KeytabEntry edited = Keytab.Decode(mixed.Encode()).Entries.Single();
        Check(view.Count == 1 && edited.QualifiedPrincipalName == "edited//名/@" && edited.PrincipalComponentCount == 4);
    }

    private static IEnumerable<int> ReadRecordCounts(byte[] keytab)
    {
        bool littleEndian = keytab[1] == 1 && BitConverter.IsLittleEndian;
        for (int offset = 2; offset < keytab.Length;)
        {
            int size = littleEndian ? BinaryPrimitives.ReadInt32LittleEndian(keytab.AsSpan(offset))
                : BinaryPrimitives.ReadInt32BigEndian(keytab.AsSpan(offset));
            yield return littleEndian ? BinaryPrimitives.ReadInt16LittleEndian(keytab.AsSpan(offset + 4))
                : BinaryPrimitives.ReadInt16BigEndian(keytab.AsSpan(offset + 4));
            offset += 4 + size;
        }
    }

    private static void CheckWriter(Keytab keytab, byte[] expected)
    {
        using var stream = new RecordingStream();
        Check(keytab.WriteTo(stream) == expected.Length);
        Check(stream.Writes == 1 && stream.ToArray().AsSpan().SequenceEqual(expected));
        Action<Stream> write = keytab.Write;
        write(stream);
        Check(stream.Writes == 2 && stream.ToArray().AsSpan(expected.Length).SequenceEqual(expected));
        Check(stream.CanWrite);

        var failure = new IOException("Synthetic writer error");
        foreach ((int count, Exception? error) in new (int, Exception?)[]
            { (expected.Length, null), (0, failure), (7, failure), (11, null) })
        {
            using var output = new MemoryStream();
            int calls = 0;
            var result = keytab.WriteCounted(encoded =>
            {
                calls++;
                Check(encoded.Span.SequenceEqual(expected));
                output.Write(encoded.Span[..count]);
                return (count, error);
            });
            Check(calls == 1 && result.BytesWritten == count && ReferenceEquals(result.Error, error));
            Check(output.ToArray().AsSpan().SequenceEqual(expected.AsSpan(0, count)));
        }

        using var broken = new RecordingStream(7, failure);
        try
        {
            keytab.WriteTo(broken);
            throw new InvalidOperationException("Expected the stream write to fail.");
        }
        catch (IOException error) when (ReferenceEquals(error, failure))
        {
            Check(broken.Writes == 1 && broken.ToArray().AsSpan().SequenceEqual(expected.AsSpan(0, 7)));
        }

        var oversized = new Keytab();
        oversized.AddEntry("fixture", new string('R', short.MaxValue + 1), "fixture-password",
            DateTimeOffset.UnixEpoch, 1, EncryptionType.Rc4Hmac);
        var rejected = oversized.WriteCounted(_ => throw new InvalidOperationException("Writer called on encode failure."));
        Check(rejected.BytesWritten == 0 && rejected.Error is OverflowException);
        using var untouched = new RecordingStream();
        try
        {
            oversized.WriteTo(untouched);
            throw new InvalidOperationException("Expected the keytab encoding to fail.");
        }
        catch (OverflowException)
        {
            Check(untouched.Writes == 0);
        }
    }

    private static void CheckCache(byte[] fixture)
    {
        var cache = new CredentialCache();
        Check(cache.Version == 0 && cache.Entries.Count == 0 && cache.Header.Count == 0 && cache.Path == "");
        cache.Unmarshal(fixture);
        cache.Path = "fixture-path";
        IReadOnlyList<CredentialCacheEntry> entries = cache.Entries;
        CredentialCacheEntry first = entries[0];
        RealmPrincipal principal = cache.DefaultPrincipal;
        IReadOnlyList<CredentialCacheHeader> header = cache.Header;
        IEnumerable<CredentialCacheEntry> filtered = cache.GetEntries();
        Check(entries.Count == 3);

        byte[] input = fixture.ToArray();
        input[15] ^= 1;
        cache.Unmarshal(input);
        Check(cache.Version == 4 && entries.Count == 6 && cache.GetEntries().Count() == 4);
        Check(filtered.Count() == 2 && ReferenceEquals(first, filtered.First()));
        Check(ReferenceEquals(first, cache.GetEntry(first.Service.Principal)));
        Check(cache.DefaultPrincipal.Principal.Matches(principal.Principal));
        Check(!ReferenceEquals(header, cache.Header) && header[0].Value[7] != cache.Header[0].Value[7]);
        CredentialCacheEntry repeated = entries[3];
        Array.Clear(input);
        Check(repeated.SessionKey.Value.AsSpan().SequenceEqual(first.SessionKey.Value));
        Check(repeated.Ticket.AsSpan().SequenceEqual(first.Ticket));
        Check(!ReferenceEquals(first.Ticket, repeated.Ticket));
        repeated.Ticket[0] ^= 1;
        Check(repeated.Ticket[0] != first.Ticket[0]);
        Check(cache.Header[0].Value[7] == 1);

        header = cache.Header;
        cache.Unmarshal(new byte[] { 5, 3, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, (byte)'R',
            0, 0, 0, 1, (byte)'u' });
        Check(cache.Version == 3 && cache.DefaultPrincipal.Realm == "R" && cache.GetClientCredentials().Username == "u");
        Check(cache.Path == "fixture-path" && ReferenceEquals(header, cache.Header) && entries.Count == 6);

        byte[] invalidHeader = fixture.ToArray();
        invalidHeader[5] = 2;
        ExpectFormatError(() => cache.Unmarshal(invalidHeader));
        Check(cache.Version == 4 && ReferenceEquals(header, cache.Header) && cache.DefaultPrincipal.Realm == "R");
        Check(entries.Count == 6);

        byte[] truncated = [.. fixture, 0];
        ExpectFormatError(() => cache.Unmarshal(truncated));
        Check(cache.Version == 4 && cache.DefaultPrincipal.Principal.Matches(principal.Principal));
        Check(cache.Path == "fixture-path" && entries.Count == 9 && cache.Header[0].Value[7] == 0);
        CredentialCache fresh = CredentialCache.Decode(fixture);
        Check(fresh.Entries.Count == 3 && fresh.Path == "");
    }

    private static void ExpectFormatError(Action action)
    {
        try { action(); }
        catch (FormatException) { return; }
        throw new InvalidOperationException("Expected a credential file format error.");
    }

    private static void Check(bool condition, [CallerArgumentExpression(nameof(condition))] string? assertion = null)
    {
        if (!condition)
            throw new InvalidOperationException($"Credential file reuse check failed: {assertion}");
    }

    private sealed class RecordingStream(int? partialCount = null, IOException? failure = null) : MemoryStream
    {
        public int Writes { get; private set; }

        public override void Write(byte[] buffer, int offset, int count)
        {
            Writes++;
            base.Write(buffer, offset, partialCount ?? count);
            if (failure is not null)
                throw failure;
        }
    }
}
