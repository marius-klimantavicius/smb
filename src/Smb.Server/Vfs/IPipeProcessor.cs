namespace Smb.Server.Vfs;

public interface IPipeProcessor
{
    /// <summary>Processes the request and returns its response.</summary>
    /// <remarks>
    /// Handles opened by <see cref="PipeBackend"/> use the request handling described by
    /// <see cref="ProcessPipeOrNull"/> and return an empty array for a null reply.
    /// </remarks>
    byte[] ProcessPipe(ReadOnlySpan<byte> input, CancellationToken cancellationToken = default);

    /// <summary>Returns the handler's response, preserving a null response when the handler supplies one.</summary>
    /// <remarks>
    /// Handles opened by <see cref="PipeBackend"/> pass a copy of nonempty input to the handler. An empty
    /// span passes an empty array to a handler registered with <see cref="PipeBackend.Register"/> and null
    /// to a handler registered with <see cref="PipeBackend.RegisterNullable"/>. The reply is the handler's
    /// own array and can share storage with the request copy.
    /// The default interface implementation forwards to <see cref="ProcessPipe"/>.
    /// </remarks>
    byte[]? ProcessPipeOrNull(ReadOnlySpan<byte> input, CancellationToken cancellationToken = default) => ProcessPipe(input, cancellationToken);
}