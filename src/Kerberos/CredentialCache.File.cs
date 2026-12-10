using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Kerberos;

public sealed partial class CredentialCache
{
    /// <summary>Atomically writes the cache as an MIT FILE version 4 credential cache.</summary>
    public void Save(string path)
    {
        path = System.IO.Path.GetFullPath(path);

        var directory = System.IO.Path.GetDirectoryName(path)!;
        var temporary = System.IO.Path.Combine(directory, System.IO.Path.GetRandomFileName());
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        var stream = new FileStream(temporary, options);
        try
        {
            using (stream)
                WriteTo(stream);

            File.Move(temporary, path, overwrite: true);
        }
        catch
        {
            File.Delete(temporary);
            throw;
        }
    }

    // Re-read under a per-path lock so updates by separate managed clients preserve each other's entries.
    internal static void UpdateFile(string path, RealmPrincipal identity, Func<CredentialCache, bool> update, CredentialCache? initial = null)
    {
        var lockPath = OperatingSystem.IsWindows() ? path.ToUpperInvariant() : path;
        var name = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(lockPath)));
        using var mutex = new Mutex(false, "Smb.Kerberos.FILE." + name);

        try
        {
            mutex.WaitOne();
        }
        catch (AbandonedMutexException)
        {
            // An interrupted writer leaves either the old or the new file in place.
        }

        try
        {
            var existing = LoadForClient(path, identity);
            var cache = existing ?? initial ?? new CredentialCache { DefaultPrincipal = identity, Version = 4 };
            if (update(cache) || (existing is null && initial is not null))
                cache.Save(path);
        }
        finally
        {
            mutex.ReleaseMutex();
        }
    }

    internal void ReplaceEntry(CredentialCacheEntry entry)
    {
        _entries.RemoveAll(old => IsOrdinaryEntry(old) && old.Service.Realm == entry.Service.Realm && old.Service.Principal.Matches(entry.Service.Principal));
        _entries.Add(entry);
    }

    internal bool RemoveServiceEntries(string? spn) => _entries.RemoveAll(entry => IsOrdinaryEntry(entry) && !IsTgt(entry) && (spn is null || entry.Service.Principal.ToString() == spn)) != 0;

    internal bool IsOrdinaryEntry(CredentialCacheEntry entry) => entry.Client.Realm == DefaultPrincipal.Realm && entry.Client.Principal.Matches(DefaultPrincipal.Principal) && entry.Service.Realm != "X-CACHECONF:" &&
        !entry.IsSessionKey && entry.SecondTicket.Length == 0;

    internal static bool IsTgt(CredentialCacheEntry entry) => entry.Service.Principal.Components is ["krbtgt", _];

    private static CredentialCache? LoadForClient(string path, RealmPrincipal identity)
    {
        CredentialCache cache;
        try
        {
            cache = Load(path);
        }
        catch (FileNotFoundException)
        {
            return null;
        }

        if (cache.DefaultPrincipal.Realm != identity.Realm || !cache.DefaultPrincipal.Principal.Matches(identity.Principal))
            throw new KerberosException(KerberosErrorCode.NoKey, "The credential cache belongs to a different principal.");

        return cache;
    }

    private void WriteTo(Stream stream)
    {
        WriteUInt16(0x0504);
        WriteUInt16(checked((ushort)Header.Sum(header => 4 + header.Value.Length)));
        foreach (var header in Header)
        {
            WriteUInt16(header.Type);
            WriteUInt16(checked((ushort)header.Value.Length));
            stream.Write(header.Value);
        }

        WritePrincipal(DefaultPrincipal);
        foreach (var entry in Entries)
        {
            WritePrincipal(entry.Client);
            WritePrincipal(entry.Service);
            WriteUInt16((ushort)entry.SessionKey.Type);
            WriteData(entry.SessionKey.Value);
            WriteTime(entry.AuthTime);
            WriteTime(entry.StartTime);
            WriteTime(entry.EndTime);
            WriteTime(entry.RenewUntil);
            stream.WriteByte(entry.IsSessionKey ? (byte)1 : (byte)0);
            WriteInt32(unchecked((int)entry.Flags.Value));
            WriteInt32(entry.Addresses.Count);
            foreach (var address in entry.Addresses)
            {
                WriteUInt16((ushort)address.Type);
                WriteData(address.Address);
            }

            WriteInt32(entry.AuthorizationData.Count);
            foreach (var item in entry.AuthorizationData)
            {
                WriteUInt16((ushort)item.Type);
                WriteData(item.Data);
            }

            WriteData(entry.Ticket);
            WriteData(entry.SecondTicket);
        }

        void WritePrincipal(RealmPrincipal principal)
        {
            WriteInt32((int)principal.Principal.Type);
            WriteInt32(principal.Principal.Components.Count);
            WriteData(Encoding.UTF8.GetBytes(principal.Realm));
            foreach (var component in principal.Principal.Components)
                WriteData(Encoding.UTF8.GetBytes(component));
        }

        void WriteData(byte[] data)
        {
            WriteInt32(data.Length);
            stream.Write(data);
        }

        void WriteTime(DateTimeOffset time) => WriteInt32(checked((int)time.ToUnixTimeSeconds()));

        void WriteInt32(int value)
        {
            Span<byte> bytes = stackalloc byte[4];
            BinaryPrimitives.WriteInt32BigEndian(bytes, value);
            stream.Write(bytes);
        }

        void WriteUInt16(ushort value)
        {
            Span<byte> bytes = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
            stream.Write(bytes);
        }
    }
}
