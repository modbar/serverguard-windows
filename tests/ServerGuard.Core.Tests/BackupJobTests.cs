using ServerGuard.Core.Backup;

namespace ServerGuard.Core.Tests;

public class BackupJobTests
{
    private static readonly TimeZoneInfo Utc = TimeZoneInfo.Utc;

    [Fact]
    public void Daily_schedule_picks_next_selected_day()
    {
        var s = new BackupSchedule { Kind = ScheduleKind.Daily, Time = "02:00", Days = [1, 3] }; // Mon, Wed
        var monday3am = new DateTimeOffset(2026, 11, 23, 3, 0, 0, TimeSpan.Zero);                    // Monday
        Assert.Equal(new DateTimeOffset(2026, 11, 25, 2, 0, 0, TimeSpan.Zero), s.NextAfter(monday3am, Utc));
        var monday1am = monday3am.AddHours(-2);
        Assert.Equal(new DateTimeOffset(2026, 11, 23, 2, 0, 0, TimeSpan.Zero), s.NextAfter(monday1am, Utc));
    }

    [Fact]
    public void Hourly_schedule_aligns_to_interval()
    {
        var s = new BackupSchedule { Kind = ScheduleKind.Hourly, IntervalHours = 6 };
        Assert.Equal(new DateTimeOffset(2026, 11, 23, 12, 0, 0, TimeSpan.Zero),
            s.NextAfter(new DateTimeOffset(2026, 11, 23, 7, 30, 0, TimeSpan.Zero), Utc));
        Assert.Null(new BackupSchedule { Kind = ScheduleKind.Manual }.NextAfter(DateTimeOffset.UtcNow, Utc));
    }

    [Fact]
    public void Gfs_retention_keeps_recent_weekly_and_monthly()
    {
        var start = new DateTimeOffset(2026, 1, 1, 2, 0, 0, TimeSpan.Zero);
        var daily = Enumerable.Range(0, 200).Select(i => start.AddDays(i)).ToList();
        var keep = new RetentionPolicy { KeepLast = 7, KeepWeekly = 4, KeepMonthly = 6 }.SelectToKeep(daily, d => d);

        var newest = daily[^1];
        Assert.All(daily.TakeLast(7), d => Assert.Contains(d, keep));
        Assert.True(keep.Count is > 7 and <= 17);
        Assert.Contains(keep, d => d < newest.AddDays(-120));   // monthly copies reach back months
        Assert.DoesNotContain(daily[0], keep);                  // oldest (Jan) is pruned
    }

    [Fact]
    public void Job_validation_normalizes_and_rejects_bad_config()
    {
        var job = BackupJobValidation.Normalize(new BackupJob
        {
            Name = " Nightly ", Destinations = [@"D:\Backups\", @"d:\backups"], Folders = [@"E:\Shares"],
            Schedule = new BackupSchedule { Days = [1, 1, 9] },
        });
        Assert.Equal("Nightly", job.Name);
        Assert.Single(job.Destinations);
        Assert.Equal([1], job.Schedule.Days);

        Assert.Throws<BackupConfigException>(() => BackupJobValidation.Normalize(new BackupJob { Name = "x", Destinations = [] }));
        Assert.Throws<BackupConfigException>(() => BackupJobValidation.Normalize(new BackupJob { Name = "x", Destinations = ["relative\\path"] }));
        Assert.Throws<BackupConfigException>(() => BackupJobValidation.Normalize(
            new BackupJob { Name = "x", Destinations = [@"E:\Shares\Backups"], Folders = [@"E:\Shares"] }));
        Assert.Throws<BackupConfigException>(() => BackupJobValidation.Normalize(
            new BackupJob { Name = "x", Destinations = [@"D:\B"], IncludeSystemState = true, SystemStateVolume = "C:" }));
    }

    [Fact]
    public void Unc_destinations_are_allowed()
    {
        var job = BackupJobValidation.Normalize(new BackupJob { Name = "x", Destinations = [@"\\nas01\backups\dc01"] });
        Assert.Equal(@"\\nas01\backups\dc01", job.Destinations[0]);
    }
}
