using System.Security.AccessControl;
using ServerGuard.Core.Directory;

namespace ServerGuard.Infrastructure.Files;

/// <summary>
/// Turns file system and ACL failures (access denied, missing drive, file in use, missing privilege) into
/// validation errors, so the API answers 400 with the reason and the audit log records the failed change.
/// </summary>
public static class FileErrors
{
    public static T Translate<T>(Func<T> work)
    {
        try { return work(); }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PrivilegeNotHeldException)
        {
            throw new DirectoryValidationException(ex.Message);
        }
    }

    public static void Translate(Action work) => Translate(() => { work(); return 0; });
}
