using ServerGuard.Infrastructure.Cloud;

namespace ServerGuard.Core.Tests;

public class CloudTests
{
    [Fact]
    public void SigV4_matches_the_aws_documentation_example()
    {
        // "GET Object" example from the AWS S3 SigV4 documentation.
        var now = new DateTimeOffset(2013, 5, 24, 0, 0, 0, TimeSpan.Zero);
        var headers = new Dictionary<string, string>
        {
            ["host"] = "examplebucket.s3.amazonaws.com", ["range"] = "bytes=0-9",
            ["x-amz-content-sha256"] = SigV4.EmptyHash, ["x-amz-date"] = "20130524T000000Z",
        };
        var auth = SigV4.Authorization("GET", "/test.txt", [], headers, SigV4.EmptyHash,
            "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", now);
        Assert.Equal("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
                     "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, " +
                     "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41", auth);
    }

    [Fact]
    public void SigV4_encoding()
    {
        Assert.Equal("a%20b%2Bc", SigV4.Enc("a b+c"));
        Assert.Equal("ServerGuard%20Backups/x.sgbak", SigV4.Enc("ServerGuard Backups/x.sgbak", keepSlash: true));
    }

    [Fact]
    public async Task Dropbox_content_hash_is_hash_of_block_hashes()
    {
        var path = Path.GetTempFileName();
        try
        {
            var data = System.Security.Cryptography.RandomNumberGenerator.GetBytes(5 * 1024 * 1024); // 2 blocks
            await File.WriteAllBytesAsync(path, data);
            var b1 = System.Security.Cryptography.SHA256.HashData(data.AsSpan(0, 4 * 1024 * 1024));
            var b2 = System.Security.Cryptography.SHA256.HashData(data.AsSpan(4 * 1024 * 1024));
            var expected = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData([.. b1, .. b2])).ToLowerInvariant();
            Assert.Equal(expected, await DropboxProvider.ContentHashAsync(path, CancellationToken.None));
        }
        finally { File.Delete(path); }
    }
}
