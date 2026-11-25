using System.Net;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;

SmbServer? server = null;
Task? serving = null;
try
{
    while (Console.ReadLine() is { } line)
    {
        if (line.StartsWith("start ", StringComparison.Ordinal) && server is null)
        {
            server = new SmbServer(new SmbServerOptions
            {
                EndPoint = new(IPAddress.Loopback, 0),
                Authentication = GuestAuthentication.CreateFactory(),
                Shares = [new DiskShare("share", new LocalBackend(line[6..]))]
            });
            serving = server.ListenAndServeAsync();
            Console.WriteLine(server.LocalEndPoint);
        }
        else if (line == "collect")
        {
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
            GC.WaitForPendingFinalizers();
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
            Console.WriteLine(GC.GetTotalMemory(forceFullCollection: false));
        }
        else if (line == "stop" && server is not null)
        {
            await server.DisposeAsync();
            await serving!;
            server = null;
            serving = null;
            Console.WriteLine("stopped");
        }
        else
        {
            throw new InvalidDataException($"Unexpected lifecycle host command '{line}'.");
        }
    }
}
finally
{
    if (server is not null)
        await server.DisposeAsync();
}
