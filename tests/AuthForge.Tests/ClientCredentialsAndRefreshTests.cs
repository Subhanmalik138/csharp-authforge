using AuthForge.Core;

namespace AuthForge.Tests;

public sealed class ClientCredentialsAndRefreshTests
{
    [Fact]
    public void ClientCredentialsIssuesTokenWithoutRefreshToken()
    {
        var fx = new ServiceFixture();
        var tokens = fx.Service.ClientCredentials("demo-service", "demo-service-secret", new[] { "read" });

        Assert.Equal("Bearer", tokens.TokenType);
        Assert.Equal(3600, tokens.ExpiresIn);
        Assert.Null(tokens.RefreshToken);
        Assert.Equal("read", tokens.Scope);

        var introspection = fx.Service.Introspect(tokens.AccessToken);
        Assert.True((bool)introspection["active"]!);
        Assert.Equal("demo-service", introspection["username"]); // sub is the client id
        Assert.Equal("demo-service", introspection["client_id"]);
    }

    [Fact]
    public void ClientCredentialsWrongSecretIsInvalidClient()
    {
        var fx = new ServiceFixture();
        var ex = Assert.Throws<OAuthException>(() =>
            fx.Service.ClientCredentials("demo-service", "wrong-secret", new[] { "read" }));
        Assert.Equal("invalid_client", ex.Error);
        Assert.Equal(401, ex.HttpStatus);
    }

    [Fact]
    public void PublicClientCannotUseClientCredentialsWithSecret()
    {
        var fx = new ServiceFixture();
        Assert.Throws<OAuthException>(() =>
            fx.Service.ClientCredentials("demo-app", "anything", new[] { "read" }));
    }

    [Fact]
    public void RefreshRotatesTokenAndOldOneDies()
    {
        var fx = new ServiceFixture();
        var (code, verifier) = fx.AuthorizeAsAlice();
        var first = fx.Service.ExchangeCode("demo-app", null, code.Code, "http://localhost:8080/callback", verifier);

        var second = fx.Service.Refresh("demo-app", null, first.RefreshToken!, null);
        Assert.NotEqual(first.AccessToken, second.AccessToken);
        Assert.NotEqual(first.RefreshToken, second.RefreshToken);

        // The rotated-out refresh token is dead.
        var ex = Assert.Throws<OAuthException>(() => fx.Service.Refresh("demo-app", null, first.RefreshToken!, null));
        Assert.Equal("invalid_grant", ex.Error);
    }

    [Fact]
    public void RefreshTokenReuseRevokesWholeFamily()
    {
        var fx = new ServiceFixture();
        var (code, verifier) = fx.AuthorizeAsAlice();
        var first = fx.Service.ExchangeCode("demo-app", null, code.Code, "http://localhost:8080/callback", verifier);
        var second = fx.Service.Refresh("demo-app", null, first.RefreshToken!, null);

        // Presenting the already-rotated token again = suspected theft.
        var ex = Assert.Throws<OAuthException>(() => fx.Service.Refresh("demo-app", null, first.RefreshToken!, null));
        Assert.Equal("invalid_grant", ex.Error);

        // The whole family is now revoked, including the newest token.
        Assert.Throws<OAuthException>(() => fx.Service.Refresh("demo-app", null, second.RefreshToken!, null));
        Assert.False((bool)fx.Service.Introspect(second.RefreshToken!)["active"]!);
    }

    [Fact]
    public void RefreshCanNarrowScopeButNotWidenIt()
    {
        var fx = new ServiceFixture();
        var (code, verifier) = fx.AuthorizeAsAlice(scopes: new[] { "openid", "read" });
        var first = fx.Service.ExchangeCode("demo-app", null, code.Code, "http://localhost:8080/callback", verifier);

        var narrowed = fx.Service.Refresh("demo-app", null, first.RefreshToken!, new[] { "read" });
        Assert.Equal("read", narrowed.Scope);

        Assert.Throws<OAuthException>(() =>
            fx.Service.Refresh("demo-app", null, narrowed.RefreshToken!, new[] { "openid", "profile" }));
    }

    [Fact]
    public void ExpiredRefreshTokenIsRejected()
    {
        var fx = new ServiceFixture();
        var (code, verifier) = fx.AuthorizeAsAlice();
        var first = fx.Service.ExchangeCode("demo-app", null, code.Code, "http://localhost:8080/callback", verifier);
        fx.Clock.Advance(TimeSpan.FromDays(31));
        Assert.Throws<OAuthException>(() => fx.Service.Refresh("demo-app", null, first.RefreshToken!, null));
    }

    [Fact]
    public void RefreshTokenForAnotherClientIsRejected()
    {
        var fx = new ServiceFixture();
        var (code, verifier) = fx.AuthorizeAsAlice();
        var first = fx.Service.ExchangeCode("demo-app", null, code.Code, "http://localhost:8080/callback", verifier);
        Assert.Throws<OAuthException>(() =>
            fx.Service.Refresh("demo-service", "demo-service-secret", first.RefreshToken!, null));
    }
}
