using AuthForge.Core;

namespace AuthForge.Tests;

/// <summary>A clock the tests can move forward to test expiry without waiting.</summary>
public sealed class FakeClock : IClock
{
    public DateTimeOffset UtcNow { get; set; } = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

    public void Advance(TimeSpan amount) => UtcNow += amount;
}

/// <summary>Shared fixture: a service wired to an in-memory store with demo data.</summary>
public sealed class ServiceFixture
{
    public InMemoryAuthStore Store { get; } = new();
    public FakeClock Clock { get; } = new();
    public JwtIssuer Issuer { get; }
    public AuthorizationService Service { get; }
    public const string IssuerUrl = "http://127.0.0.1:5299";

    public ServiceFixture()
    {
        Issuer = SigningKeys.GetOrCreate(Store);
        Service = new AuthorizationService(Store, Issuer, IssuerUrl, Clock);

        Store.SaveUser(new User { Username = "alice", PasswordHash = PasswordHasher.Hash("wonderland") });
        Store.SaveClient(new OAuthClient
        {
            ClientId = "demo-app",
            RedirectUris = new List<string> { "http://localhost:8080/callback" },
            AllowedScopes = new List<string> { "openid", "profile", "read" },
        });
        Store.SaveClient(new OAuthClient
        {
            ClientId = "demo-service",
            SecretHash = PasswordHasher.Hash("demo-service-secret"),
            RedirectUris = new List<string> { "http://localhost:8080/callback" },
            AllowedScopes = new List<string> { "read", "write" },
        });
    }

    public (string Verifier, string Challenge) NewPkce() => Pkce.Generate();

    public (AuthorizationCode Code, string Verifier) AuthorizeAsAlice(
        string clientId = "demo-app",
        string redirectUri = "http://localhost:8080/callback",
        string[]? scopes = null,
        string? method = "S256")
    {
        var (verifier, challenge) = NewPkce();
        var code = Service.Authorize(
            clientId, redirectUri, "alice", "wonderland",
            scopes ?? new[] { "openid", "read" },
            challenge, method);
        return (code, verifier);
    }
}
