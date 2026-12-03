using AuthForge.Core;

namespace AuthForge.Tests;

public sealed class AuthorizationCodeFlowTests
{
    private const string RedirectUri = "http://localhost:8080/callback";

    [Fact]
    public void FullCodeFlowIssuesTokens()
    {
        var fx = new ServiceFixture();
        var (code, verifier) = fx.AuthorizeAsAlice();

        var tokens = fx.Service.ExchangeCode("demo-app", null, code.Code, RedirectUri, verifier);

        Assert.Equal("Bearer", tokens.TokenType);
        Assert.Equal(3600, tokens.ExpiresIn);
        Assert.Equal("openid read", tokens.Scope);
        Assert.NotNull(tokens.RefreshToken);
        Assert.Equal(2, tokens.AccessToken.Count(c => c == '.')); // a JWT

        var introspection = fx.Service.Introspect(tokens.AccessToken);
        Assert.True((bool)introspection["active"]!);
        Assert.Equal("alice", introspection["username"]);
        Assert.Equal("demo-app", introspection["client_id"]);
    }

    [Fact]
    public void WrongVerifierIsRejected()
    {
        var fx = new ServiceFixture();
        var (code, _) = fx.AuthorizeAsAlice();
        var ex = Assert.Throws<OAuthException>(() =>
            fx.Service.ExchangeCode("demo-app", null, code.Code, RedirectUri, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        Assert.Equal("invalid_grant", ex.Error);
    }

    [Fact]
    public void MissingVerifierIsRejected()
    {
        var fx = new ServiceFixture();
        var (code, _) = fx.AuthorizeAsAlice();
        Assert.Throws<OAuthException>(() => fx.Service.ExchangeCode("demo-app", null, code.Code, RedirectUri));
    }

    [Fact]
    public void WrongRedirectUriIsRejected()
    {
        var fx = new ServiceFixture();
        var (code, verifier) = fx.AuthorizeAsAlice();
        var ex = Assert.Throws<OAuthException>(() =>
            fx.Service.ExchangeCode("demo-app", null, code.Code, "http://localhost:8080/other", verifier));
        Assert.Equal("invalid_grant", ex.Error);
    }

    [Fact]
    public void CodeIsSingleUse()
    {
        var fx = new ServiceFixture();
        var (code, verifier) = fx.AuthorizeAsAlice();
        fx.Service.ExchangeCode("demo-app", null, code.Code, RedirectUri, verifier);
        Assert.Throws<OAuthException>(() => fx.Service.ExchangeCode("demo-app", null, code.Code, RedirectUri, verifier));
    }

    [Fact]
    public void ExpiredCodeIsRejected()
    {
        var fx = new ServiceFixture();
        var (code, verifier) = fx.AuthorizeAsAlice();
        fx.Clock.Advance(TimeSpan.FromMinutes(11));
        Assert.Throws<OAuthException>(() => fx.Service.ExchangeCode("demo-app", null, code.Code, RedirectUri, verifier));
    }

    [Fact]
    public void CodeForAnotherClientIsRejected()
    {
        var fx = new ServiceFixture();
        var (code, verifier) = fx.AuthorizeAsAlice();
        // demo-service is confidential; exchanging demo-app's code as demo-service must fail.
        var ex = Assert.Throws<OAuthException>(() =>
            fx.Service.ExchangeCode("demo-service", "demo-service-secret", code.Code, RedirectUri, verifier));
        Assert.Equal("invalid_grant", ex.Error);
    }

    [Fact]
    public void WrongPasswordIsAccessDenied()
    {
        var fx = new ServiceFixture();
        var (verifier, challenge) = Pkce.Generate();
        var ex = Assert.Throws<OAuthException>(() =>
            fx.Service.Authorize("demo-app", RedirectUri, "alice", "wrong-password",
                new[] { "openid" }, challenge, "S256"));
        Assert.Equal("access_denied", ex.Error);
        Assert.Equal(401, ex.HttpStatus);
    }

    [Fact]
    public void UnknownClientIsInvalidRequest()
    {
        var fx = new ServiceFixture();
        var (verifier, challenge) = Pkce.Generate();
        var ex = Assert.Throws<OAuthException>(() =>
            fx.Service.Authorize("no-such-client", RedirectUri, "alice", "wonderland",
                new[] { "openid" }, challenge, "S256"));
        Assert.Equal("invalid_request", ex.Error);
    }

    [Fact]
    public void UnregisteredRedirectUriIsRejected()
    {
        var fx = new ServiceFixture();
        var (verifier, challenge) = Pkce.Generate();
        Assert.Throws<OAuthException>(() =>
            fx.Service.Authorize("demo-app", "http://evil.example/callback", "alice", "wonderland",
                new[] { "openid" }, challenge, "S256"));
    }

    [Fact]
    public void DisallowedScopeIsRejected()
    {
        var fx = new ServiceFixture();
        var (verifier, challenge) = Pkce.Generate();
        var ex = Assert.Throws<OAuthException>(() =>
            fx.Service.Authorize("demo-app", RedirectUri, "alice", "wonderland",
                new[] { "admin" }, challenge, "S256"));
        Assert.Equal("invalid_scope", ex.Error);
    }

    [Fact]
    public void PublicClientWithoutPkceIsRejected()
    {
        var fx = new ServiceFixture();
        Assert.Throws<OAuthException>(() =>
            fx.Service.Authorize("demo-app", RedirectUri, "alice", "wonderland",
                new[] { "openid" }, null, null));
    }

    [Fact]
    public void ConfidentialClientCanSkipPkce()
    {
        // A confidential client authenticates with its secret at the token
        // endpoint, so no PKCE challenge is required at authorize time.
        var fx = new ServiceFixture();
        var code = fx.Service.Authorize("demo-service", "http://localhost:8080/callback", "alice", "wonderland",
            new[] { "read" }, null, null);
        var tokens = fx.Service.ExchangeCode("demo-service", "demo-service-secret", code.Code, "http://localhost:8080/callback");
        Assert.Equal("Bearer", tokens.TokenType);
    }

    [Fact]
    public void PlainPkceMethodWorks()
    {
        var fx = new ServiceFixture();
        var (verifier, _) = Pkce.Generate();
        var code = fx.Service.Authorize("demo-app", RedirectUri, "alice", "wonderland",
            new[] { "read" }, verifier, "plain");
        var tokens = fx.Service.ExchangeCode("demo-app", null, code.Code, RedirectUri, verifier);
        Assert.Equal("Bearer", tokens.TokenType);
    }
}
