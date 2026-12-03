using System.Text.Json;
using AuthForge.Core;

namespace AuthForge.Tests;

public sealed class JwtTests
{
    private readonly FakeClock _clock = new();
    private readonly JwtIssuer _issuer;

    public JwtTests() => _issuer = SigningKeys.GetOrCreate(new InMemoryAuthStore());

    [Fact]
    public void IssuedTokenValidatesWithExpectedClaims()
    {
        var token = _issuer.Issue("http://127.0.0.1:5299", "alice", "http://127.0.0.1:5299",
            new[] { "openid", "read" }, "demo-app", TimeSpan.FromHours(1), _clock);
        var result = JwtValidator.Validate(token, _issuer.PublicKey, "http://127.0.0.1:5299", "http://127.0.0.1:5299", _clock);

        Assert.True(result.Valid);
        Assert.Equal("alice", result.Subject);
        Assert.Equal("demo-app", result.ClientId);
        Assert.Equal(new[] { "openid", "read" }, result.Scopes);
        Assert.NotNull(result.TokenId);
    }

    [Fact]
    public void TamperedPayloadFailsSignatureCheck()
    {
        var token = _issuer.Issue("http://127.0.0.1:5299", "alice", "http://127.0.0.1:5299",
            new[] { "read" }, "demo-app", TimeSpan.FromHours(1), _clock);
        var parts = token.Split('.');
        var tamperedPayload = parts[1][..^2] + "AA";
        var tampered = $"{parts[0]}.{tamperedPayload}.{parts[2]}";
        Assert.False(JwtValidator.Validate(tampered, _issuer.PublicKey, "http://127.0.0.1:5299", "http://127.0.0.1:5299", _clock).Valid);
    }

    [Fact]
    public void ExpiredTokenIsInvalid()
    {
        var token = _issuer.Issue("http://127.0.0.1:5299", "alice", "http://127.0.0.1:5299",
            new[] { "read" }, "demo-app", TimeSpan.FromMinutes(1), _clock);
        _clock.Advance(TimeSpan.FromMinutes(2));
        Assert.False(JwtValidator.Validate(token, _issuer.PublicKey, "http://127.0.0.1:5299", "http://127.0.0.1:5299", _clock).Valid);
    }

    [Fact]
    public void WrongIssuerOrAudienceIsInvalid()
    {
        var token = _issuer.Issue("http://127.0.0.1:5299", "alice", "http://127.0.0.1:5299",
            new[] { "read" }, "demo-app", TimeSpan.FromHours(1), _clock);
        Assert.False(JwtValidator.Validate(token, _issuer.PublicKey, "http://evil.example", "http://127.0.0.1:5299", _clock).Valid);
        Assert.False(JwtValidator.Validate(token, _issuer.PublicKey, "http://127.0.0.1:5299", "http://other.example", _clock).Valid);
    }

    [Fact]
    public void TokenFromAnotherKeyIsInvalid()
    {
        var other = SigningKeys.GetOrCreate(new InMemoryAuthStore());
        var token = other.Issue("http://127.0.0.1:5299", "alice", "http://127.0.0.1:5299",
            new[] { "read" }, "demo-app", TimeSpan.FromHours(1), _clock);
        Assert.False(JwtValidator.Validate(token, _issuer.PublicKey, "http://127.0.0.1:5299", "http://127.0.0.1:5299", _clock).Valid);
    }

    [Fact]
    public void MalformedTokenIsInvalid()
    {
        Assert.False(JwtValidator.Validate("not.a.token", _issuer.PublicKey, "http://127.0.0.1:5299", "http://127.0.0.1:5299", _clock).Valid);
        Assert.False(JwtValidator.Validate("", _issuer.PublicKey, "http://127.0.0.1:5299", "http://127.0.0.1:5299", _clock).Valid);
    }

    [Fact]
    public void JwksContainsMatchingRsaKey()
    {
        var jwks = JsonDocument.Parse(_issuer.JwksJson());
        var key = jwks.RootElement.GetProperty("keys")[0];
        Assert.Equal("RSA", key.GetProperty("kty").GetString());
        Assert.Equal("RS256", key.GetProperty("alg").GetString());
        Assert.Equal(_issuer.KeyId, key.GetProperty("kid").GetString());
        Assert.True(key.GetProperty("n").GetString()!.Length > 100);
        Assert.Equal("AQAB", key.GetProperty("e").GetString()); // 65537
    }

    [Fact]
    public void KeySurvivesPemRoundTrip()
    {
        var pem = _issuer.ExportPrivateKeyPem();
        var restored = JwtIssuer.ImportPrivateKeyPem(pem);
        var token = new JwtIssuer(restored, _issuer.KeyId).Issue("http://127.0.0.1:5299", "alice",
            "http://127.0.0.1:5299", new[] { "read" }, "demo-app", TimeSpan.FromHours(1), _clock);
        Assert.True(JwtValidator.Validate(token, _issuer.PublicKey, "http://127.0.0.1:5299", "http://127.0.0.1:5299", _clock).Valid);
    }
}
