namespace ServerGuard.Infrastructure.Files;

/// <param name="Root">Local folder holding one folder per user, e.g. D:\Users. Null until IT sets it up.</param>
public sealed record HomeFolderSettings(string? Root, string ShareName = "Users$", string DriveLetter = "H", bool AutoCreate = false);

public enum HomeStatus { None, Ok, MissingFolder, ElsewhereConfigured, NeedsRepair }

public sealed record HomeFolderUser(
    string Sam, string? Name, string? HomeDirectory, string? HomeDrive, HomeStatus Status, IReadOnlyList<string> AlsoHasAccess);

/// <param name="Message">Starts with "ok:" or "failed:".</param>
public sealed record HomeFolderResult(string Sam, bool Success, string Message);

public sealed record HomeSetupResult(string Root, string Share, IReadOnlyList<string> Warnings);

public sealed record ProvisionRequest(IReadOnlyList<string>? Users, string? Group);

public sealed record HomeAclCheck(bool Ok, IReadOnlyList<string> AlsoHasAccess);
