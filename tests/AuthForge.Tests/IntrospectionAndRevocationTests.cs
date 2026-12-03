using AuthForge.Core;

namespace AuthForge.Tests;

public sealed class IntrospectionAndRevocationTests
{
    [Fact]
    public void UnknownTokenIsInactiveNotAnError()
    {
        var fx = new ServiceFixture();
        Assert.False((bool)fx.Service.Introspect("definitely-not-a-token")["active"]!);
        Assert.False((bool)fx.Service.Introspect("aaa.bbb.ccc")["active"]!);
    }

    [Fact]
    public void RefreshTokenIntrospectsActive()
    {
        var fx = new ServiceFixture();
        var (code, verifier) = fx.AuthorizeAsAlice();
        var tokens = fx.Service.ExchangeCode("demo-app", null, code.Code, "http://localhost:8080/callback", verifier);

        var result = fx.Service.Introspect(tokens.RefreshToken!);
        Assert.True((bool)result["active"]!);
        Assert.Equal("refresh_token", result["token_type"]);
        Assert.Equal("alice", result["username"]);
        Assert.Equal("openid read", result["scope"]);
    }

    [Fact]
    public void RevokedAccessTokenIntrospectsInactive()
    {
        var fx = new ServiceFixture();
        var (code, verifier) = fx.AuthorizeAsAlice();
        var tokens = fx.Service.ExchangeCode("demo-app", null, code.Code, "http://localhost:8080/callback", verifier);

        fx.Service.Revoke(tokens.AccessToken, "access_token");
        Assert.False((bool)fx.Service.Introspect(tokens.AccessToken)["active"]!);
    }

    [Fact]
    public void RevokedRefreshTokenIntrospectsInactive()
    {
        var fx = new ServiceFixture();
        var (code, verifier) = fx.AuthorizeAsAlice();
        var tokens = fx.Service.ExchangeCode("demo-app", null, code.Code, "http://localhost:8080/callback", verifier);

        fx.Service.Revoke(tokens.RefreshToken!, "refresh_token");
        Assert.False((bool)fx.Service.Introspect(tokens.RefreshToken!)["active"]!);
        Assert.Throws<OAuthException>(() => fx.Service.Refresh("demo-app", null, tokens.RefreshToken!, null));
    }

    [Fact]
    public void RevokingUnknownTokenDoesNotThrow()
    {
        var fx = new ServiceFixture();
        fx.Service.Revoke("no-such-token", null);
        fx.Service.Revoke("aaa.bbb.ccc", "access_token");
    }

    [Fact]
    public void ExpiredAccessTokenIntrospectsInactive()
    {
        var fx = new ServiceFixture();
        var tokens = fx.Service.ClientCredentials("demo-service", "demo-service-secret", new[] { "read" });
        fx.Clock.Advance(TimeSpan.FromHours(2));
        Assert.False((bool)fx.Service.Introspect(tokens.AccessToken)["active"]!);
    }
}
