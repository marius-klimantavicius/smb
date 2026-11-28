namespace Smb.Server.Vfs;

// A stable entry ID lets delete-on-close survive renames and reuse of the old pathname.
internal interface IRemoveAfterClose
{
    void RemoveAfterClose(CancellationToken cancellationToken);
}