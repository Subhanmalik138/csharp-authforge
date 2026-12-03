using AuthForge.Core;

namespace AuthForge.Tests;

public sealed class PkceTests
{
    [Fact]
    public void S256ChallengeMatchesRfc7636AppendixBVector()
    {
        // RFC 7636 §B: verifier dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
        // must produce challenge E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM.
        var challenge = Pkce.ComputeChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "S256");
        Assert.Equal("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", challenge);
    }

    [Fact]
    public void PlainMethodPassesVerifierThrough()
    {
        Assert.Equal("abc123", Pkce.ComputeChallenge("abc123", "plain"));
    }

    [Fact]
    public void UnsupportedMethodThrows()
    {
        Assert.Throws<ArgumentException>(() => Pkce.ComputeChallenge("abc", "md5"));
        Assert.False(Pkce.IsValidMethod("md5"));
    }

    [Fact]
    public void GeneratedPairVerifies()
    {
        var (verifier, challenge) = Pkce.Generate();
        Assert.True(Pkce.IsValidVerifier(verifier));
        Assert.True(Pkce.Verify(verifier, challenge, "S256"));
    }

    [Fact]
    public void WrongVerifierFails()
    {
        var (_, challenge) = Pkce.Generate();
        Assert.False(Pkce.Verify("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", challenge, "S256"));
    }

    [Fact]
    public void ShortVerifierIsRejected()
    {
        Assert.False(Pkce.IsValidVerifier("too-short"));
        Assert.False(Pkce.Verify("too-short", Pkce.ComputeChallenge("too-short", "S256"), "S256"));
    }

    [Fact]
    public void NoChallengeMeansNothingToProve()
    {
        Assert.True(Pkce.Verify(null, null, "S256"));
        Assert.True(Pkce.Verify("anything", null, "S256"));
    }
}
