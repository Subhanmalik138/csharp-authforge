using AuthForge.Core;

namespace AuthForge.Tests;

public sealed class PasswordHasherTests
{
    [Fact]
    public void HashAndVerifyRoundTrip()
    {
        var hash = PasswordHasher.Hash("correct horse battery staple");
        Assert.True(PasswordHasher.Verify("correct horse battery staple", hash));
    }

    [Fact]
    public void WrongPasswordFails()
    {
        var hash = PasswordHasher.Hash("correct horse battery staple");
        Assert.False(PasswordHasher.Verify("correct horse battery staples", hash));
        Assert.False(PasswordHasher.Verify("", hash));
    }

    [Fact]
    public void SamePasswordProducesDifferentHashes()
    {
        Assert.NotEqual(PasswordHasher.Hash("same"), PasswordHasher.Hash("same"));
    }

    [Fact]
    public void MalformedStoredHashFailsSafely()
    {
        Assert.False(PasswordHasher.Verify("anything", "not-a-hash"));
        Assert.False(PasswordHasher.Verify("anything", ""));
        Assert.False(PasswordHasher.Verify("anything", "$pbkdf2-sha256$bad$bad$bad"));
    }
}
