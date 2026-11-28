"""Verify the host distribution and NuGet consumers using only a fresh local feed."""

from pathlib import Path
import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile


ROOT = Path(__file__).resolve().parents[2]
SHARED = {"Smb.Authentication", "Smb.Cryptography", "Smb.Transport", "Smb.Wire"}
DEPENDENCIES = {name: set() for name in SHARED | {"Kerberos"}}
DEPENDENCIES["Smb.Client"] = SHARED
DEPENDENCIES["Smb.Server"] = SHARED | {"Kerberos", "Microsoft.Extensions.Logging", "Microsoft.Extensions.Logging.Abstractions"}
HOST_LIBRARIES = SHARED | {"Kerberos", "Smb.Server"}
SERVER_PACKAGES = {"Microsoft.Extensions." + name for name in (
    "Logging", "Logging.Abstractions", "DependencyInjection", "DependencyInjection.Abstractions", "Options", "Primitives",
)}
UPSTREAM_LICENSES = {
    "Kerberos": ["gokrb5.LICENSE", "gokrb5.NOTICE"],
    "Smb.Authentication": ["go-x-crypto-v0.54.0.LICENSE"],
    "Smb.Cryptography": ["go-smb2-cmac.LICENSE", "go-smb2-ccm.LICENSE"],
    "Smb.Server": ["go-smb-server.LICENSE", "go-filepath.LICENSE", "sqlite-consumer.LICENSE",
                   "dotcc.LICENSE", "microsoft-extensions.LICENSE"],
    "Smb.Transport": ["go-smb-server.LICENSE", "go-smb2.LICENSE"],
}
KERBEROS_LICENSES = [
    "aescts.LICENSE", "dnsutils.LICENSE", "go-stdlib.LICENSE", "go-x-crypto.LICENSE",
    "go-x-net.LICENSE", "goidentity.LICENSE", "gorilla-securecookie.LICENSE",
    "gorilla-sessions.LICENSE", "rpc.LICENSE",
]

CONSUMERS = {
    "Kerberos": Path(__file__).with_name("KerberosConsumer.cs").read_text(),
    "Smb.Client": r'''
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Smb.Authentication;
using Smb.Client;
using Smb.Transport;

using var auth = new NtlmInitiator(user: "package-test", password: "fixture");
var dialer = new Dialer { Initiator = auth };
if (dialer.Negotiator is null || auth.Negotiate().Length == 0)
    return 1;

var capacity = new SmbFileSystemInfo(blockSize: 512, fragmentSize: 8, totalBlockCount: 1000,
    freeBlockCount: 450, availableBlockCount: 300);
CheckFileSystemInfo(capacity);
CheckFileSystemInfo(new ConsumerFileSystemInfo());
var (blockSize, fragmentSize, total, free, available) = capacity;
if (capacity != new SmbFileSystemInfo(blockSize, fragmentSize, total, free, available) ||
    (capacity with { AvailableBlockCount = available - 1 }) !=
        new SmbFileSystemInfo(blockSize, fragmentSize, total, free, available - 1))
    throw new InvalidOperationException("SmbFileSystemInfo must support deconstruction, with expressions and value equality.");

const string initial = "initial";
const string changed = "  revised %s\n雪\0 ";
var cause = new IOException("cause");
var internalError = new SmbInternalException(message: initial);
var invalidResponse = new SmbInvalidResponseException(message: initial, cause: cause);
if (internalError.RawMessage != initial || invalidResponse.RawMessage != initial)
    throw new InvalidOperationException("The constructors must expose the supplied raw text.");
CheckMessage(internalError, "internal error: " + initial);
CheckMessage(invalidResponse, "invalid response error: " + initial);
var transport = new SmbTransportException(invalidResponse);
var pathError = new SmbPathException("stat", "file", transport);
var linkError = new SmbLinkException("rename", "old", "new", transport);
CheckMessage(new SmbTransportException(null), "connection error: <nil>");
CheckMessage(Activator.CreateInstance<SmbTransportException>(), "connection error: <nil>");

internalError.RawMessage = changed;
invalidResponse.RawMessage = changed;
CheckMessage(internalError, "internal error: " + changed);
CheckMessage(invalidResponse, "invalid response error: " + changed);
CheckMessage(transport, "connection error: invalid response error: " + changed);
CheckMessage(pathError, "stat file: connection error: invalid response error: " + changed);
CheckMessage(linkError, "rename old new: connection error: invalid response error: " + changed);
transport.Cause = cause;
CheckMessage(pathError, "stat file: connection error: cause");
transport.Cause = null;
CheckMessage(linkError, "rename old new: connection error: <nil>");
if (!ReferenceEquals(transport.InnerException, invalidResponse))
    throw new InvalidOperationException("Replacing the reported cause changed the original exception chain.");

var contextError = new SmbContextException();
if (contextError.IsTimeout || contextError.Cause is not null)
    throw new InvalidOperationException("The empty context error must have no cause or timeout.");
var wrappedContext = new SmbContextException(cause: contextError);
var contextPath = new SmbPathException("open", "file", wrappedContext);
CheckMissingCause(contextPath);
foreach (var (next, timeoutExpected) in new (Exception, bool)[] {
    (SmbContextException.DeadlineExceeded, true), (new TimeoutException("context deadline exceeded"), false),
    (new IOException("wrapped: context deadline exceeded", SmbContextException.DeadlineExceeded), false),
    (SmbContextException.Canceled, false) })
{
    contextError.Cause = next;
    CheckMessage(contextPath, "open file: " + next.Message);
    if (contextError.IsTimeout != timeoutExpected || wrappedContext.IsTimeout)
        throw new InvalidOperationException("The context timeout must follow the current cause.");
}
contextError.Cause = null;
CheckMissingCause(contextPath);
CheckTimeoutPredicates();
internalError.RawMessage = "";
invalidResponse.RawMessage = "";
CheckMessage(internalError, "internal error: ");
CheckMessage(invalidResponse, "invalid response error: ");
if (!ReferenceEquals(invalidResponse.InnerException, cause))
    throw new InvalidOperationException("The invalid response must retain its cause.");

ReadOnlyMemory<byte>[] errorData = [new byte[] { 4, 2 }];
var response = new SmbResponseException(status: 0xC0000022, errorData: errorData);
if (response.Status != 0xC0000022)
    throw new InvalidOperationException("The response must expose the supplied status.");
response.Status = 0xC000007F;
CheckMessage(response, "response error: An operation failed because the disk was full.");
response.Status = 0xDEADBEEF;
CheckMessage(response, "response error: ");
response.Status = 0;
CheckMessage(response, "response error: The operation completed successfully. ");
if (response.Status != 0 || !ReferenceEquals(response.ErrorData, errorData))
    throw new InvalidOperationException("The response must expose the new status and retain its data.");

using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
CancellationToken token = timeout.Token;
await CheckTransportEofAsync(dialer, token);
using var fileAuth = new NtlmInitiator("alice", "secret", "WORKGROUP");
await using SmbSession session = await new Dialer { Initiator = fileAuth }
    .ConnectAsync("127.0.0.1", int.Parse(args[0]), token);
await using SmbShare share = await session.MountAsync(@"\\127.0.0.1\share", token);
const string name = "package-io.bin";
using var canceled = new CancellationTokenSource();
canceled.Cancel();
using var expired = new SmbDeadline(DateTimeOffset.UnixEpoch);
await CheckContextAsync(share.WithContext(canceled.Token), SmbContextException.Canceled, canceled.Token);
await CheckContextAsync(share.WithDeadline(expired), SmbContextException.DeadlineExceeded);
try
{
    await using SmbFile file = await share.CreateAsync(name, token);
    SmbWriteResult first = await file.WriteWithResultAsync(new byte[] { 1, 2 }, token);
    SmbWriteResult patch = await file.WriteAtWithResultAsync(new byte[] { 3 }, 1, token);
    var (bytesWritten, error) = await file.WriteStringWithResultAsync("é", token);
    if (first != new SmbWriteResult(2, null) || patch != new SmbWriteResult(1, null) ||
        bytesWritten != 2 || error is not null || file.Position != 4)
        throw new InvalidOperationException("Unexpected packaged write result or position.");

    byte[] readback = [42, 42, 42, 42, 42];
    SmbReadResult at = await file.ReadAtWithResultAsync(readback, 0, token);
    if (at != new SmbReadResult(4, null) || file.Position != 4 ||
        !readback.AsSpan().SequenceEqual(new byte[] { 1, 3, 0xc3, 0xa9, 42 }))
        throw new InvalidOperationException("Unexpected packaged positional read result, data or position.");

    SmbReadResult eof = await file.ReadWithResultAsync(readback, token);
    if (eof != new SmbReadResult(0, SmbErrors.EndOfFile) || eof.Error is not EndOfStreamException { Message: "EOF" } ||
        await file.ReadAtWithResultAsync(readback, 4, token) != eof || file.Position != 4 ||
        await file.ReadWithResultAsync(Memory<byte>.Empty, token) != new SmbReadResult(0, null))
        throw new InvalidOperationException("Packaged read results did not distinguish EOF from empty success.");

    SmbReadFileResult contents = await share.ReadFileWithResultAsync(name, token);
    if (contents.Error is not null || contents.Data is not [1, 3, 0xc3, 0xa9])
        throw new InvalidOperationException("The packaged whole-file result lost the file contents.");

    await CheckCountedCopiesAsync(file, token);

    var invalidOrigin = await file.SeekWithResultAsync(0, (SeekOrigin)3, token);
    if (invalidOrigin.Position != -1 || !SmbFileErrors.IsInvalidArgument(invalidOrigin.Error) ||
        invalidOrigin.Error.Message != $"seek {name}: invalid argument")
        throw new InvalidOperationException("The packaged client lost the invalid seek origin error.");

    var beforeStart = await file.SeekWithResultAsync(-1, SeekOrigin.Begin, token);
    if (beforeStart.Position != -1 || beforeStart.Error is not null)
        throw new InvalidOperationException("A successful seek to -1 returned an error.");
    await file.CloseAsync(token);
    var closedSeek = await file.SeekWithResultAsync(0, SeekOrigin.End, token);
    if (closedSeek.Position != -1 || closedSeek.Error is not
        { Operation: "seek", Path: name, InnerException: SmbResponseException { Status: 0xC0000008 } })
        throw new InvalidOperationException("The packaged seek lost its failure position or server status.");
    await file.SeekAsync(0, SeekOrigin.Begin, token);
    SmbReadResult closed = await file.ReadWithResultAsync(readback, token);
    if (closed is not { BytesRead: 0, Error: SmbPathException
        { Operation: "read", Path: name, InnerException: SmbResponseException { Status: 0xC0000008 } } })
        throw new InvalidOperationException("Packaged read result did not expose the peer's invalid handle status.");
}
finally
{
    await share.RemoveAsync(name, token);
}
SmbReadFileResult removed = await share.DirFS(".").ReadFileWithResultAsync(name, token);
if (removed.Data is not null || removed.Error is not { Operation: "open", Path: name } ||
    !SmbFileErrors.IsNotExist(removed.Error))
    throw new InvalidOperationException("The packaged DirFS result lost the open failure.");
await share.UnmountAsync(token);
await session.LogoffAsync(token);

return 0;

static void CheckTimeoutPredicates()
{
    static SmbPathException PathError(Exception error) => new("read", "file", error);
    static SmbLinkException LinkError(Exception error) => new("copy", "file", "other", error);
    var deadline = new SmbContextException { Cause = SmbContextException.DeadlineExceeded };
    foreach (Exception error in new Exception[] { deadline, SmbContextException.DeadlineExceeded,
        PathError(deadline), LinkError(deadline), LinkError(PathError(deadline)), PathError(PathError(deadline)),
        new SocketException((int)SocketError.TimedOut), new SocketException((int)SocketError.WouldBlock) })
    {
        if (!SmbFileErrors.IsTimeout(error))
            throw new InvalidOperationException($"Missed timeout on {error.GetType().Name}.");
    }
    foreach (Exception error in new Exception[] { null, new SmbContextException { Cause = SmbContextException.Canceled },
        PathError(LinkError(deadline)), LinkError(LinkError(deadline)), PathError(new SmbTransportException(deadline)),
        new IOException("context deadline exceeded") })
    {
        if (SmbFileErrors.IsTimeout(error))
            throw new InvalidOperationException($"Unexpected timeout on {error?.GetType().Name}.");
    }
}

static async Task CheckCountedCopiesAsync(SmbFile file, CancellationToken token)
{
    var failure = new IOException("callback failure");
    var shortWrite = new IOException("short write");
    foreach (IOException writerError in new IOException[] { null, null, shortWrite })
    {
        file.Position = 0;
        using var copied = new MemoryStream();
        SmbCopyResult download = await file.WriteToCountedAsync((buffer, callbackToken) =>
        {
            if (callbackToken != token)
                throw new InvalidOperationException("The writer received a different cancellation token.");
            int accepted = Math.Min(3, buffer.Length);
            copied.Write(buffer.Span[..accepted]);
            return ValueTask.FromResult(new SmbWriteResult(accepted, writerError));
        }, token);
        if (download.BytesCopied != 3 || !ReferenceEquals(download.Error, writerError ?? SmbErrors.ShortWrite) ||
            download.Error is not { Message: "short write" } || file.Position != 4 || copied.Position != 3 ||
            !copied.ToArray().AsSpan().SequenceEqual(new byte[] { 1, 3, 0xc3 }))
            throw new InvalidOperationException("The counted writer lost accepted bytes, error identity, message or position.");
    }

    foreach (Exception readerError in new Exception[] { failure, SmbErrors.EndOfFile, new EndOfStreamException("EOF") })
    {
        file.Position = 0;
        SmbCopyResult upload = await file.ReadFromCountedAsync((buffer, callbackToken) =>
        {
            if (callbackToken != token)
                throw new InvalidOperationException("The reader received a different cancellation token.");
            "abc"u8.CopyTo(buffer.Span);
            return ValueTask.FromResult(new SmbReadResult(3, readerError));
        }, token);
        Exception expected = ReferenceEquals(readerError, SmbErrors.EndOfFile) ? null : readerError;
        byte[] data = new byte[4];
        if (upload.BytesCopied != 3 || !ReferenceEquals(upload.Error, expected) || file.Position != 3 ||
            await file.ReadAtAsync(data, 0, token) != 4 ||
            !data.AsSpan().SequenceEqual(new byte[] { 97, 98, 99, 0xa9 }))
            throw new InvalidOperationException("The counted reader lost data, the error or the file position.");
    }
    Console.WriteLine("Counted copy package checks passed (short write message and identity, caller error precedence, counts and positions).");
}

static async Task CheckTransportEofAsync(Dialer dialer, CancellationToken token)
{
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    Task<SmbSession> dialing = dialer.ConnectAsync("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, token);
    await using (var peer = new DirectTcpConnection(await listener.AcceptSocketAsync(token), DirectTcpRole.Server))
    {
        using DirectTcpFrame frame = await peer.ReadMessageAsync(token) ?? throw new EndOfStreamException();
    }

    try { await using SmbSession session = await dialing; }
    catch (SmbTransportException error) when (error.Cause is EndOfStreamException eof && error.InnerException == eof)
    {
        CheckMessage(error, "connection error: EOF");
        error.Cause = new IOException("replacement");
        CheckMessage(error, "connection error: replacement");
        error.Cause = null;
        CheckMessage(error, "connection error: <nil>");
        if (error.InnerException != eof)
            throw new InvalidOperationException("Editing the transport error lost the original EOF.");
        return;
    }
    throw new InvalidOperationException("Disconnecting during negotiation must report transport EOF.");
}

async Task CheckContextAsync(SmbShare view, Exception expected, CancellationToken? originalToken = null)
{
    try { await using SmbFile file = await view.OpenAsync(name).WaitAsync(token); }
    catch (SmbPathException error) when (error is
        { Operation: "open", Path: name, InnerException: SmbContextException context } &&
        ReferenceEquals(context.Cause, expected) && context.InnerException is OperationCanceledException inner)
    {
        var operationToken = context.CancellationToken;
        if (context.IsTimeout != ReferenceEquals(expected, SmbContextException.DeadlineExceeded) ||
            operationToken != inner.CancellationToken || (originalToken is { } manual && operationToken != manual))
            throw new InvalidOperationException("The path error lost its context timeout classification or token.");
        CheckMessage(error, $"open {name}: {expected.Message}");
        context.Cause = new IOException("replacement");
        CheckMessage(error, $"open {name}: replacement");
        context.Cause = null;
        CheckMissingCause(error);
        if (context.IsTimeout || context.InnerException != inner || context.CancellationToken != operationToken)
            throw new InvalidOperationException("Editing the context error changed its original cancellation details.");
        return;
    }
    throw new InvalidOperationException("Opening through a stopped context must report a path context error.");
}

static void CheckMissingCause(Exception error)
{
    try { _ = error.Message; }
    catch (InvalidOperationException) { return; }
    throw new InvalidOperationException("Reading a context error message requires a cause.");
}

static void CheckMessage(Exception error, string expected)
{
    if (error.Message != expected)
        throw new InvalidOperationException($"Expected <{expected}>, received <{error.Message}>.");
}

static void CheckFileSystemInfo(ISmbFileSystemInfo info)
{
    if ((info.BlockSize, info.FragmentSize, info.TotalBlockCount, info.FreeBlockCount, info.AvailableBlockCount)
        != (512UL, 8UL, 1000UL, 450UL, 300UL))
        throw new InvalidOperationException("Unexpected filesystem capacity through ISmbFileSystemInfo.");
}

sealed class ConsumerFileSystemInfo : ISmbFileSystemInfo
{
    public ulong BlockSize => 512;
    public ulong FragmentSize => 8;
    public ulong TotalBlockCount => 1000;
    public ulong FreeBlockCount => 450;
    public ulong AvailableBlockCount => 300;
}
''',
    "Smb.Server": '''
using System;
using System.Net;
using System.Security.Cryptography;
using Smb.Authentication;
using Smb.Kerberos;
using Smb.Server;
using Smb.Server.Sqlite;
using Smb.Server.Vfs;
using var loggerFactory = Microsoft.Extensions.Logging.LoggerFactory.Create(builder => { });
SqliteLog.Logger = loggerFactory.CreateLogger("SQLite");
const string database = "consumer.sqlite";
string sample = "O'Brien 雪";
using (var db = new SqliteConnection(database))
{
    db.ExecuteNonQuery("CREATE TABLE samples (value TEXT)");
    db.BeginTransaction();
    SqliteCommandText insert = $"INSERT INTO samples VALUES ({sample})";
    db.ExecuteNonQuery(insert);
    db.Commit();
}
using (var db = new SqliteConnection(database))
{
    if (db.LibVersionNumber != Managed.Database.Sqlite.SQLITE_VERSION_NUMBER ||
        db.QueryFirstOrDefault<SqliteScalarString>("SELECT value FROM samples").Value != sample)
        throw new InvalidOperationException("Packaged SQLite failed to reopen the stored value.");
}
var pipeBackend = new PipeBackend();
byte[] pipeReply = null;
pipeBackend.Register("service", input => { input[0]++; return pipeReply; });
var pipeHandle = pipeBackend.Open(new("service", CreateDisposition.Open));
var processor = (IPipeProcessor)pipeHandle;
byte[] pipeRequest = [7];
if (processor.ProcessPipeOrNull(pipeRequest) is not null || processor.ProcessPipe(pipeRequest).Length != 0)
    throw new InvalidOperationException("Expected the nullable pipe result to preserve null.");
foreach (byte[] response in new byte[][] { [], [9] })
{
    pipeReply = response;
    if (!ReferenceEquals(processor.ProcessPipeOrNull(pipeRequest), response) || pipeRequest[0] != 7)
        throw new InvalidOperationException("Unexpected pipe response ownership or caller input.");
}
pipeHandle.Close();
byte[] echoInput = null;
pipeBackend.RegisterNullable("echo", input =>
{
    echoInput = input;
    if (input is { Length: > 0 })
        input[0]++;
    return input;
});
if (new OpenOptions() != new OpenOptions("", CreateDisposition.Supersede))
    throw new InvalidOperationException("Unexpected VFS open option defaults.");
var echoHandle = pipeBackend.Open(new OpenOptions { Path = "echo", Disposition = (uint)CreateDisposition.Open });
var echoProcessor = (IPipeProcessor)echoHandle;
var echoed = echoProcessor.ProcessPipeOrNull(pipeRequest);
if (!ReferenceEquals(echoed, echoInput) || echoed is not [8] || pipeRequest[0] != 7)
    throw new InvalidOperationException("Expected the echo reply to use the callback's copy of the request.");
if (echoProcessor.ProcessPipeOrNull([]) is not null || echoInput is not null)
    throw new InvalidOperationException("Expected an empty transaction to pass null to the echo callback.");
if (echoHandle.WriteWithResult(0, pipeRequest) != new HandleWriteResult(pipeRequest.Length, null))
    throw new InvalidOperationException("Unexpected count for a direct pipe write.");
echoHandle.Close();
if (echoHandle.ReadWithError(0, pipeRequest) != (0, HandleReadExtensions.EndOfFile))
    throw new InvalidOperationException("Expected the shared EOF error from a closed pipe.");
var cause = new System.IO.EndOfStreamException();
var partialRead = new HandleIoException(2, cause);
if (partialRead.BytesTransferred != 2 || !ReferenceEquals(partialRead.InnerException, cause))
    return 1;
var entry = new Smb.Server.Vfs.FileInfo("plain", 42, false, 0, default, default, default, default);
if (new Smb.Server.Vfs.FileInfo { Name = "plain", Size = 42 } != entry ||
    new Smb.Server.Vfs.FileInfo().GetUtf8NameBytes().Length != 0)
    throw new InvalidOperationException("Unexpected VFS file metadata defaults.");
byte[] raw = [0xe2, 0x82, 0x41];
var rawEntry = entry.WithUtf8Name(raw);
raw[0] = 0;
rawEntry.GetUtf8NameBytes()[1] = 0;
var copied = rawEntry with { Size = 43 };
if (copied.Name != "��A" || !copied.GetUtf8NameBytes().AsSpan().SequenceEqual(new byte[] { 0xe2, 0x82, 0x41 }))
    return 1;
if (entry.WithUtf8Name("plain"u8) != entry || rawEntry != entry.WithUtf8Name([0xe2, 0x82, 0x41]))
    return 1;
var renamed = rawEntry with { Name = "水" };
if (!renamed.GetUtf8NameBytes().AsSpan().SequenceEqual("水"u8))
    return 1;
const string user = "package-test";
const string domain = "PORT";
const string password = "fixture";
const string sid = "S-1-5-21-1-2-3-1000";
var credentials = new MemoryCredentials();
credentials.Add(domain, user, password);
int verified = 0;
var factory = AuthenticationCallbacks.WithVerifiedIdentity(NtlmServer.CreateFactory(credentials, "PORT"),
    (identity, cancellationToken) => {
        cancellationToken.ThrowIfCancellationRequested();
        verified++;
        return System.Threading.Tasks.ValueTask.FromResult(identity with { Sid = sid, Groups = ["local"] });
    });
using var client = new NtlmInitiator(user, password, domain);
var initiator = new SpnegoInitiator(client);
var acceptor = factory();
var challenge = await acceptor.AcceptAsync(initiator.Negotiate());
if (verified != 0 || challenge.Identity is not null || challenge.OutputToken is null)
    return 1;
var result = await acceptor.AcceptAsync(initiator.Authenticate(challenge.OutputToken));
if (result.SessionKey is not { Length: > 0 } key)
    return 1;
CryptographicOperations.ZeroMemory(key);
if (verified != 1 || result.Identity is not { Username: user, Domain: domain, Sid: sid, Groups: ["local"] })
    return 1;
initiator.Complete(result.OutputToken);

var kerberos = KerberosAuthentication.CreateFactory(new Keytab(), new KerberosServiceOptions {
    MaxClockSkew = System.TimeSpan.FromMinutes(2), KeytabPrincipal = "cifs/port.test",
    Logger = _ => { }, DecodePac = false
});
if (object.ReferenceEquals(kerberos(), kerberos()))
    return 1;

await using var server = new SmbServer(new SmbServerOptions {
    EndPoint = new(IPAddress.Loopback, 0),
    Shares = [new DiskShare("test", new PipeBackend())],
    Authentication = factory
});
using var stop = new System.Threading.CancellationTokenSource();
var listening = server.ListenAndServeAsync(stop.Token);
int port = server.LocalEndPoint?.Port ?? 0;
await stop.CancelAsync();
await listening;
return port > 0 ? 0 : 1;
''',
}


def dotnet(cwd, *args, env=None, capture_output=False):
    return subprocess.run(
        ["dotnet", *map(str, args)], cwd=cwd, env=env, check=True,
        capture_output=capture_output, text=True,
    )


def license_sources(name):
    sources = [ROOT / "notices" / filename for filename in UPSTREAM_LICENSES.get(name, [])]
    kerberos = ROOT / "src" / "Kerberos" / "Licenses"
    if name == "Kerberos":
        sources.extend(kerberos / filename for filename in KERBEROS_LICENSES)
    elif name == "Smb.Authentication":
        sources.append(kerberos / "go-x-crypto.LICENSE")
    return sources


def inspect_package(feed, name, configuration):
    [package] = list(feed.glob(f"{name}.*.nupkg"))
    with zipfile.ZipFile(package) as archive:
        [nuspec] = [path for path in archive.namelist() if path.endswith(".nuspec")]
        metadata = ET.fromstring(archive.read(nuspec)).find("{*}metadata")
        version = metadata.findtext("{*}version")
        actual = {d.get("id") for d in metadata.findall(".//{*}dependency")}
        if metadata.findtext("{*}id") != name or actual != DEPENDENCIES[name]:
            raise ValueError(f"{package.name} declares {sorted(actual)}, expected {sorted(DEPENDENCIES[name])}")
        assembly = f"lib/net10.0/{name}.dll"
        if assembly not in archive.namelist():
            raise ValueError(f"No .NET 10 assembly in {package.name}")
        project = ROOT / "src" / name
        built = project / "bin" / configuration / "net10.0" / f"{name}.dll"
        if archive.read(assembly) != built.read_bytes():
            raise ValueError(f"{package.name} does not contain the {configuration} build of {name}")
        notices = {f"licenses/{path.name}": path for path in license_sources(name)}
        if name != "Smb.Server":
            notices["THIRD-PARTY-NOTICES.txt"] = project / "THIRD-PARTY-NOTICES.txt"
        for entry, source in notices.items():
            if entry not in archive.namelist() or archive.read(entry) != source.read_bytes():
                raise ValueError(f"{package.name} is missing the original {entry}")
        return version


def inspect_host(publish, command, env):
    expected = {}
    for name in sorted(HOST_LIBRARIES):
        for source in license_sources(name):
            entry = f"licenses/{source.name}"
            if entry in expected and expected[entry] != source:
                raise ValueError(f"Host license destination has multiple sources: {entry}")
            expected[entry] = source
        if name != "Smb.Server":
            expected[f"{name}.THIRD-PARTY-NOTICES.txt"] = ROOT / "src" / name / "THIRD-PARTY-NOTICES.txt"

    entries = [*publish.glob("*THIRD-PARTY-NOTICES.txt"), *(publish / "licenses").rglob("*")]
    actual = {path.relative_to(publish).as_posix() for path in entries if path.is_file()}
    if actual != expected.keys():
        raise ValueError(f"{publish.name} has unexpected notices {sorted(actual - expected.keys())} "
                         f"and missing notices {sorted(expected.keys() - actual)}")
    for entry, source in expected.items():
        if (publish / entry).read_bytes() != source.read_bytes():
            raise ValueError(f"{publish.name} changed the original bytes of {entry}")

    result = subprocess.run([*command, "--help"], cwd=publish, env=env, check=True,
                            capture_output=True, text=True, timeout=30)
    if not result.stdout.startswith("Usage\n") or "kerberos-auth" not in result.stdout:
        raise ValueError(f"{publish.name} did not print Smb.Host help")
    print(f"{publish.name} passed with {len(expected)} original license and notice files.", flush=True)


def verify_host(scratch, feed, env, configuration):
    project = ROOT / "src" / "Smb.Host" / "Smb.Host.csproj"
    publish = scratch / "host-publish"
    dotnet(ROOT, "publish", project, "-c", configuration, "--no-build", "-o", publish, env=env)
    deps = json.loads((publish / "Smb.Host.deps.json").read_text(encoding="utf-8"))
    actual = {key.split("/")[0]: entry["type"] for key, entry in deps["libraries"].items()}
    expected = dict.fromkeys(HOST_LIBRARIES | {"Smb.Host"}, "project")
    expected.update(dict.fromkeys(SERVER_PACKAGES, "package"))
    if actual != expected:
        raise ValueError(f"Unexpected host runtime dependencies: {actual}")
    inspect_host(publish, ["dotnet", publish / "Smb.Host.dll"], env)

    rid = dotnet(ROOT, "msbuild", project, "-nologo", "-getProperty:NETCoreSdkRuntimeIdentifier",
                 env=env, capture_output=True).stdout.strip()
    # Use the installed apphost and keep RID-specific restore output out of the checked-in lock files.
    # The single-file analyzer requires a NuGet pack even for a framework-dependent bundle.
    options = (
        "-r", rid, "-p:SelfContained=false", "-p:PublishSingleFile=true",
        "-p:IncludeAllContentForSelfExtract=true", "-p:EnableSingleFileAnalyzer=false",
        f"-p:ArtifactsPath={scratch / 'single-file-artifacts'}",
    )
    dotnet(ROOT, "restore", project, "--source", feed, f"-p:Configuration={configuration}", *options,
           "-p:RestorePackagesWithLockFile=false", f"-p:NuGetLockFilePath={scratch / 'unused.lock.json'}", env=env)
    publish = scratch / "host-single-file"
    dotnet(ROOT, "publish", project, "-c", configuration, "--no-restore", *options, "-o", publish, env=env)
    if (publish / "Smb.Host.dll").exists():
        raise ValueError("Single-file publish left Smb.Host.dll outside the bundle")
    apphost = publish / ("Smb.Host.exe" if os.name == "nt" else "Smb.Host")
    inspect_host(publish, [apphost], {**env, "DOTNET_BUNDLE_EXTRACT_BASE_DIR": str(scratch / "bundle")})


def verify_client_consumer(scratch, consumer, configuration, env):
    share = scratch / "io-share"
    share.mkdir()
    host = scratch / "host-publish" / "Smb.Host.dll"
    log = scratch / "io-host.log"
    command = ["dotnet", str(host), "ntlm-auth", "--addr", "127.0.0.1:0", "--dir", str(share)]
    with log.open("w") as output, subprocess.Popen(command, stdout=output, stderr=output, env=env) as server:
        try:
            deadline = time.monotonic() + 15
            while server.poll() is None and time.monotonic() < deadline:
                if match := re.search(r"server listening on 127\.0\.0\.1:(\d+)", log.read_text()):
                    dotnet(consumer, "run", "-c", configuration, "--no-restore", "--", match[1], env=env)
                    if any(share.iterdir()):
                        raise RuntimeError("The package consumer left files in the temporary SMB share")
                    return
                time.sleep(0.05)
            raise RuntimeError(f"Could not start the temporary SMB host:\n{log.read_text()}")
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


def verify(scratch, configuration):
    feed = scratch / "feed"
    feed.mkdir()
    # Seed only the locked external packages. All SMB package consumers restore from the local feed.
    server = ROOT / "src" / "Smb.Server"
    dotnet(ROOT, "restore", server / "Smb.Server.csproj", "--locked-mode")
    assets = json.loads((server / "obj" / "project.assets.json").read_text())
    for identity, library in assets["libraries"].items():
        if identity.split("/")[0] in SERVER_PACKAGES:
            archive = identity.lower().replace("/", ".") + ".nupkg"
            source = next(path for folder in assets["packageFolders"]
                          if (path := Path(folder) / library["path"] / archive).is_file())
            shutil.copyfile(source, feed / archive)
    env = {**os.environ, "NUGET_PACKAGES": str(scratch / "package-cache")}
    # The host and client project references cover every packaged library.
    for name in ("Smb.Host", "Smb.Client"):
        project = ROOT / "src" / name / f"{name}.csproj"
        dotnet(ROOT, "restore", project, "--locked-mode", "--source", feed, f"-p:Configuration={configuration}", env=env)
        dotnet(ROOT, "build", project, "-c", configuration, "--no-restore", env=env)
    verify_host(scratch, feed, env, configuration)
    versions = {}
    for name in sorted(DEPENDENCIES):
        dotnet(ROOT, "pack", ROOT / "src" / name, "-c", configuration, "--no-build", "-o", feed, env=env)
        versions[name] = inspect_package(feed, name, configuration)

    for name, program in CONSUMERS.items():
        consumer = scratch / name
        consumer.mkdir()
        (consumer / "Program.cs").write_text(program.lstrip())
        (consumer / "Consumer.csproj").write_text(f'''<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework></PropertyGroup>
  <ItemGroup><PackageReference Include="{name}" Version="{versions[name]}" /></ItemGroup>
</Project>
''')
        dotnet(consumer, "restore", "--source", feed, f"-p:Configuration={configuration}", env=env)
        if name == "Smb.Client":
            verify_client_consumer(scratch, consumer, configuration, env)
        else:
            arguments = ["--", ROOT / "tests" / "Kerberos.Tests" / "Reference"] if name == "Kerberos" else []
            dotnet(consumer, "run", "-c", configuration, "--no-restore", *arguments, env=env)
        print(f"{name} package consumer passed.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--configuration", choices=("Debug", "Release"), default="Release")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="smb-packages-") as directory:
        verify(Path(directory), args.configuration)
