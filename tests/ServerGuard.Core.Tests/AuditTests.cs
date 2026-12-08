using System.Text.Json;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Auditing;
using ServerGuard.Infrastructure.Auditing;

namespace ServerGuard.Core.Tests;

public class AuditChainTests
{
    private static List<AuditEntry> BuildChain(int n)
    {
        var list = new List<AuditEntry>();
        for (var i = 0; i < n; i++)
            list.Add(AuditChain.Next(list.LastOrDefault(), new AuditEvent("admin", $"act{i}", "t", null, true), DateTimeOffset.UnixEpoch.AddMinutes(i)));
        return list;
    }

    [Fact]
    public void Valid_chain_verifies() => Assert.True(AuditChain.Verify(BuildChain(10)).IsValid);

    [Fact]
    public void Edited_record_is_detected()
    {
        var chain = BuildChain(5);
        chain[2] = chain[2] with { Actor = "attacker" };
        var r = AuditChain.Verify(chain);
        Assert.False(r.IsValid);
        Assert.Equal(3, r.BrokenAtSequence);
    }

    [Fact]
    public void Deleted_record_is_detected()
    {
        var chain = BuildChain(5);
        chain.RemoveAt(1);
        Assert.False(AuditChain.Verify(chain).IsValid);
    }

    [Fact]
    public void Resealed_edit_still_breaks_next_link()
    {
        var chain = BuildChain(5);
        chain[2] = (chain[2] with { Action = "forged" }).Seal();
        var r = AuditChain.Verify(chain);
        Assert.False(r.IsValid);
        Assert.Equal(4, r.BrokenAtSequence);
    }
}

public class FileAuditLogTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"sg-audit-{Guid.NewGuid():N}.jsonl");

    private FileAuditLog NewLog() =>
        new(Options.Create(new AuditOptions { FilePath = _path }), TimeProvider.System);

    [Fact]
    public async Task Persists_and_continues_chain_across_instances()
    {
        await NewLog().AppendAsync(new AuditEvent("a", "one", null, null, true));
        await NewLog().AppendAsync(new AuditEvent("a", "two", null, null, true));

        var log = NewLog();
        var all = await log.ReadAsync();
        Assert.Equal([1L, 2L], all.Select(e => e.Sequence));
        Assert.True((await log.VerifyAsync()).IsValid);
    }

    [Fact]
    public async Task Detects_tampering_on_disk()
    {
        var log = NewLog();
        await log.AppendAsync(new AuditEvent("a", "user.delete", "jdoe", null, true));
        await log.AppendAsync(new AuditEvent("a", "gpo.link", "OU=HR", null, true));

        var lines = await File.ReadAllLinesAsync(_path);
        lines[0] = lines[0].Replace("jdoe", "someone-else");
        await File.WriteAllLinesAsync(_path, lines);

        Assert.False((await NewLog().VerifyAsync()).IsValid);
    }

    public void Dispose()
    {
        if (File.Exists(_path)) File.Delete(_path);
    }
}
