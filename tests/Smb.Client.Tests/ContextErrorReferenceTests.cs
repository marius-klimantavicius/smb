using System.Net.Sockets;
using Smb.Client;

internal static class ContextErrorReferenceTests
{
    internal static async Task<IReadOnlyDictionary<string, Observation>> RunAsync(Dialer dialer, string host, int port,
        SmbSession session, SmbShare share)
    {
        var observations = new Dictionary<string, Observation>();
        using var canceled = new CancellationTokenSource();
        var sessionView = session.WithContext(canceled.Token);
        var view = share.WithContext(canceled.Token);
        await using var file = await view.OpenAsync(".");
        canceled.Cancel();

        using (var socket = new Socket(SocketType.Stream, ProtocolType.Tcp))
        {
            await socket.ConnectAsync(host, port);
            await CaptureAsync("dialcontext", () => dialer.DialAsync(socket, canceled.Token));
        }
        await CaptureAsync("mount", () => sessionView.MountAsync("somewhere"));
        await CaptureAsync("listsharename", () => sessionView.ListShareNamesAsync());
        await CaptureAsync("logoff", () => sessionView.LogoffAsync());

        await CaptureAsync("chmod", () => view.ChmodAsync("aaa", 0));
        await CaptureAsync("chtimes", () => view.SetTimesAsync("aaa", DateTimeOffset.MinValue, DateTimeOffset.MinValue));
        await CaptureAsync("create", () => view.CreateAsync("aaa"));
        await CaptureAsync("lstat", () => view.LstatAsync("aaa"));
        await CaptureAsync("mkdir", () => view.CreateDirectoryAsync("aaa", 0));
        await CaptureAsync("mkdirall", () => view.CreateDirectoryAllAsync("aaa", 0));
        await CaptureAsync("open", () => view.OpenAsync("aaa"));
        await CaptureAsync("openfile", () => view.OpenFileAsync("aaa", SmbOpenFlags.ReadOnly, 0));
        await CaptureAsync("readdir", () => view.ReadDirectoryAsync("aaa"));
        var readFile = await view.ReadFileWithResultAsync("aaa");
        Record("readfile", readFile.Data, readFile.Error);
        var readLink = await view.ReadLinkWithResultAsync("aaa");
        Record("readlink", readLink.Target, readLink.Error);
        await CaptureAsync("remove", () => view.RemoveAsync("aaa"));
        await CaptureAsync("removeall", () => view.RemoveAllAsync("aaa"));
        await CaptureAsync("rename", () => view.RenameAsync("aaa", "bbb"));
        await CaptureAsync("stat", () => view.StatAsync("aaa"));
        await CaptureAsync("statfs", () => view.StatFileSystemAsync("aaa"));
        await CaptureAsync("symlink", () => view.CreateSymbolicLinkAsync("aaa", "bbb"));
        await CaptureAsync("truncate", () => view.TruncateAsync("aaa", 0));
        await CaptureAsync("writefile", () => view.WriteFileAsync("aaa", ReadOnlyMemory<byte>.Empty, 0));
        await CaptureAsync("umount", () => view.UnmountAsync());

        // Result-returning overloads expose the counts and nil/empty shapes that Go returns alongside errors.
        await CaptureAsync("fchmod", () => file.ChmodAsync(0));
        var read = await file.ReadWithResultAsync(new byte[10]);
        Record("fread", read.BytesRead, read.Error);
        var readAt = await file.ReadAtWithResultAsync(new byte[10], 0);
        Record("freadat", readAt.BytesRead, readAt.Error);
        using var source = new MemoryStream("aaa"u8.ToArray());
        var readFrom = await file.ReadFromWithResultAsync(source);
        Record("freadfrom", readFrom.BytesCopied, readFrom.Error);
        var entries = await file.ReadDirectoryWithResultAsync(-1);
        Record("freaddir", entries.Entries, entries.Error);
        var names = await file.ReadDirectoryNamesWithResultAsync(-1);
        Record("freaddirnames", names.Entries, names.Error);
        var (position, seekError) = await file.SeekWithResultAsync(1, SeekOrigin.End);
        Record("fseek", position, seekError);
        await CaptureAsync("fstat", () => file.StatAsync());
        await CaptureAsync("fstatfs", () => file.StatFileSystemAsync());
        await CaptureAsync("fsync", () => file.FlushAsync());
        await CaptureAsync("ftruncate", () => file.TruncateAsync(1));
        Record("rewind1", await file.SeekAsync(0, SeekOrigin.Begin));
        var write = await file.WriteWithResultAsync("aa"u8.ToArray());
        Record("fwrite", write.BytesWritten, write.Error);
        var writeAt = await file.WriteAtWithResultAsync("aa"u8.ToArray(), 0);
        Record("fwriteat", writeAt.BytesWritten, writeAt.Error);
        Record("rewind2", await file.SeekAsync(0, SeekOrigin.Begin));
        var writeString = await file.WriteStringWithResultAsync("aa");
        Record("fwritestring", writeString.BytesWritten, writeString.Error);
        Record("rewind3", await file.SeekAsync(0, SeekOrigin.Begin));
        using var destination = new MemoryStream();
        destination.Write("aaa"u8);
        var writeTo = await file.WriteToWithResultAsync(destination);
        Record("fwriteto", writeTo.BytesCopied, writeTo.Error);

        return observations;

        async Task CaptureAsync(string call, Func<Task> invoke)
        {
            try
            {
                await invoke();
                Record(call, "unexpected success");
            }
            catch (Exception error) when (error is SmbContextException or SmbPathException or SmbLinkException)
            {
                Record(call, null, error);
            }
        }

        void Record(string call, object? value, Exception? error = null)
        {
            var (wrapper, operation, path, newPath, cause) = error switch
            {
                SmbPathException e => ("path", e.Operation, e.Path, null, e.InnerException),
                SmbLinkException e => ("link", e.Operation, e.OldPath, e.NewPath, e.InnerException),
                SmbContextException e => ("context", null, null, null, e),
                null => ((string?)null, null, null, null, (Exception?)null),
                _ => (error.GetType().Name, null, null, null, error)
            };
            var context = cause as SmbContextException;
            observations.Add(call, new Observation(value, wrapper, operation, path, newPath,
                ReferenceEquals(context?.Cause, SmbContextException.Canceled), context?.IsTimeout ?? false, error?.Message));
        }
    }

    internal sealed record Observation
    {
        public object? Value { get; init; }
        public string? Wrapper { get; init; }
        public string? Operation { get; init; }
        public string? Path { get; init; }
        public string? NewPath { get; init; }
        public bool Canceled { get; init; }
        public bool Timeout { get; init; }
        public string? Message { get; init; }

        public Observation(
            object? Value,
            string? Wrapper,
            string? Operation,
            string? Path,
            string? NewPath,
            bool Canceled,
            bool Timeout,
            string? Message)
        {
            this.Value = Value;
            this.Wrapper = Wrapper;
            this.Operation = Operation;
            this.Path = Path;
            this.NewPath = NewPath;
            this.Canceled = Canceled;
            this.Timeout = Timeout;
            this.Message = Message;
        }

        public void Deconstruct(
            out object? Value,
            out string? Wrapper,
            out string? Operation,
            out string? Path,
            out string? NewPath,
            out bool Canceled,
            out bool Timeout,
            out string? Message)
        {
            Value = this.Value;
            Wrapper = this.Wrapper;
            Operation = this.Operation;
            Path = this.Path;
            NewPath = this.NewPath;
            Canceled = this.Canceled;
            Timeout = this.Timeout;
            Message = this.Message;
        }
    }
}
