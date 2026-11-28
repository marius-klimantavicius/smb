namespace Smb.Server.Vfs;

public interface ISetInfoer
{
    void SetInfo(SetInfoRequest request, CancellationToken cancellationToken = default);
}