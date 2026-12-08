using Microsoft.Data.Sqlite;

namespace ServerGuard.Infrastructure.Storage;

/// <summary>
/// The embedded SQLite database (data\db\serverguard.db) for records that grow without bound and are queried a lot:
/// the audit log and user activity. Small settings documents stay as JSON files (see <see cref="JsonFile"/>).
/// WAL mode lets readers run while one writer appends; every call opens a pooled connection, so nothing is held open
/// between requests and <see cref="SqliteConnection.ClearAllPools"/> releases the file (restore, tests).
/// </summary>
public sealed class SgDatabase
{
    public const string Folder = "db";
    public const string FileName = "serverguard.db";

    /// <summary>Bumped whenever <see cref="Migrations"/> gains a step.</summary>
    private static readonly string[] Migrations =
    [
        // 1: audit log + activity
        """
        CREATE TABLE IF NOT EXISTS audit(
            seq     INTEGER PRIMARY KEY,
            at      TEXT    NOT NULL,
            actor   TEXT,
            action  TEXT,
            target  TEXT,
            success INTEGER NOT NULL,
            entry   TEXT    NOT NULL);
        CREATE INDEX IF NOT EXISTS ix_audit_action ON audit(action);
        CREATE TABLE IF NOT EXISTS activity(
            id      INTEGER PRIMARY KEY,
            at      INTEGER NOT NULL,
            kind    TEXT    NOT NULL,
            user    TEXT,
            machine TEXT,
            target  TEXT    NOT NULL,
            detail  TEXT,
            event   TEXT    NOT NULL);
        CREATE INDEX IF NOT EXISTS ix_activity_at ON activity(at);
        CREATE INDEX IF NOT EXISTS ix_activity_kind_at ON activity(kind, at);
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
        """,
    ];

    private readonly string _connectionString;
    private readonly Lock _gate = new();
    private bool _ready;

    public SgDatabase() : this(PathIn(JsonFile.DataDirectory)) { }

    public SgDatabase(string path)
    {
        FilePath = Path.GetFullPath(path);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = FilePath, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Private, Pooling = true,
            DefaultTimeout = 30,
        }.ToString();
    }

    public string FilePath { get; }

    public static string PathIn(string dataDirectory) => Path.Combine(dataDirectory, Folder, FileName);

    /// <summary>An open connection with the schema in place. Dispose it (pooled).</summary>
    public SqliteConnection Open()
    {
        if (!_ready)
            lock (_gate)
                if (!_ready) { Migrate(); _ready = true; }
        var c = new SqliteConnection(_connectionString);
        c.Open();
        Exec(c, "PRAGMA busy_timeout = 10000; PRAGMA foreign_keys = ON;");
        return c;
    }

    private void Migrate()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        using var c = new SqliteConnection(_connectionString);
        c.Open();
        // WAL is persistent (stored in the file); FULL sync keeps the audit chain intact across power loss.
        Exec(c, "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 10000;");
        var version = Convert.ToInt32(Scalar(c, "PRAGMA user_version;"));
        if (version > Migrations.Length)
            throw new InvalidOperationException($"{FilePath} was created by a newer ServerGuard (schema {version}). Install the newer version again.");
        for (var v = version; v < Migrations.Length; v++)
        {
            using var tx = c.BeginTransaction();
            Exec(c, Migrations[v], tx);
            Exec(c, $"PRAGMA user_version = {v + 1};", tx);
            tx.Commit();
        }
    }

    public string? GetMeta(string key)
    {
        using var c = Open();
        return Scalar(c, "SELECT value FROM meta WHERE key = $k", null, ("$k", key)) as string;
    }

    public void SetMeta(string key, string value)
    {
        using var c = Open();
        Exec(c, "INSERT INTO meta(key, value) VALUES($k, $v) ON CONFLICT(key) DO UPDATE SET value = excluded.value", null, ("$k", key), ("$v", value));
    }

    /// <summary>Size of the database including its WAL file.</summary>
    public long SizeBytes()
    {
        long Size(string p) => File.Exists(p) ? new FileInfo(p).Length : 0;
        return Size(FilePath) + Size(FilePath + "-wal");
    }

    /// <summary>
    /// Writes a consistent copy of a live database to <paramref name="target"/> (VACUUM INTO: a single committed
    /// snapshot, no WAL needed to read it). Used by backups and the standby copy instead of copying the open file.
    /// Returns false when there is no database at <paramref name="source"/>.
    /// </summary>
    public static bool Snapshot(string source, string target)
    {
        if (!File.Exists(source)) return false;
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        if (File.Exists(target)) File.Delete(target);
        var cs = new SqliteConnectionStringBuilder { DataSource = source, Mode = SqliteOpenMode.ReadWrite, Pooling = false, DefaultTimeout = 60 }.ToString();
        using var c = new SqliteConnection(cs);
        c.Open();
        Exec(c, "PRAGMA busy_timeout = 30000;");
        Exec(c, "VACUUM INTO $t", null, ("$t", target));
        return true;
    }

    /// <summary>True for files that belong to the live database (the .db plus its -wal/-shm companions).</summary>
    public static bool IsDatabaseFile(string relativePath)
    {
        var p = relativePath.Replace('\\', '/');
        return p.StartsWith(Folder + "/", StringComparison.OrdinalIgnoreCase);
    }

    internal static int Exec(SqliteConnection c, string sql, SqliteTransaction? tx = null, params (string Name, object? Value)[] args)
    {
        using var cmd = Command(c, sql, tx, args);
        return cmd.ExecuteNonQuery();
    }

    internal static object? Scalar(SqliteConnection c, string sql, SqliteTransaction? tx = null, params (string Name, object? Value)[] args)
    {
        using var cmd = Command(c, sql, tx, args);
        var v = cmd.ExecuteScalar();
        return v is DBNull ? null : v;
    }

    internal static SqliteCommand Command(SqliteConnection c, string sql, SqliteTransaction? tx = null, params (string Name, object? Value)[] args)
    {
        var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        foreach (var (name, value) in args) cmd.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return cmd;
    }
}
