using System.Security.Cryptography;

namespace AuthForge.Core;

/// <summary>A clock abstraction so token lifetimes are testable without waiting.</summary>
public interface IClock
{
    DateTimeOffset UtcNow { get; }
}

/// <summary>The production clock: wall-clock UTC time.</summary>
public sealed class SystemClock : IClock
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}

/// <summary>
/// An OAuth2 client registered with this authorization server.
/// Public clients (SPAs, mobile apps, CLIs) have no secret and must use PKCE;
/// confidential clients authenticate with a secret on the token endpoint.
/// </summary>
public sealed class OAuthClient
{
    public required string ClientId { get; set; }

    /// <summary>PBKDF2 hash of the client secret; null for public clients.</summary>
    public string? SecretHash { get; set; }

    public List<string> RedirectUris { get; set; } = new();

    /// <summary>Scopes this client is allowed to request. Empty means none.</summary>
    public List<string> AllowedScopes { get; set; } = new();

    public bool IsPublic => SecretHash is null;

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>A resource-owner account that can log in at /authorize.</summary>
public sealed class User
{
    public required string Username { get; set; }

    /// <summary>PBKDF2 hash of the password.</summary>
    public required string PasswordHash { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// A single-use authorization code (RFC 6749 §4.1.2). Bound to one client,
/// one redirect URI, one user, and one PKCE challenge. Ten-minute lifetime.
/// </summary>
public sealed class AuthorizationCode
{
    public required string Code { get; set; }
    public required string ClientId { get; set; }
    public required string RedirectUri { get; set; }
    public required string Username { get; set; }
    public required List<string> Scopes { get; set; }
    public string? CodeChallenge { get; set; }
    public string CodeChallengeMethod { get; set; } = "S256";
    public DateTimeOffset ExpiresAt { get; set; }
    public bool Used { get; set; }
}

/// <summary>
/// An opaque refresh token (RFC 6749 §6). Tokens belong to a family: rotating
/// a token invalidates its parent, and presenting an already-rotated token
/// revokes the whole family (reuse detection, RFC 6819 §5.2.2.3).
/// </summary>
public sealed class RefreshToken
{
    public required string Token { get; set; }
    public required string ClientId { get; set; }
    public required string Username { get; set; }
    public required List<string> Scopes { get; set; }
    public required string FamilyId { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public bool Revoked { get; set; }
    public string? ReplacedBy { get; set; }
}

/// <summary>The scopes this server knows about, with a one-line description each.</summary>
public static class ScopeRegistry
{
    public static readonly IReadOnlyDictionary<string, string> KnownScopes =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["openid"] = "OpenID Connect identity",
            ["profile"] = "Basic profile information",
            ["email"] = "Email address",
            ["read"] = "Read protected resources",
            ["write"] = "Create and modify protected resources",
            ["admin"] = "Administrative operations",
        };

    public static bool IsKnown(string scope) => KnownScopes.ContainsKey(scope);

    /// <summary>True when every requested scope is known and allowed for the client.</summary>
    public static bool IsAllowed(OAuthClient client, IEnumerable<string> requested, out string? badScope)
    {
        foreach (var scope in requested)
        {
            if (!IsKnown(scope) || !client.AllowedScopes.Contains(scope, StringComparer.Ordinal))
            {
                badScope = scope;
                return false;
            }
        }

        badScope = null;
        return true;
    }
}

/// <summary>Cryptographically random, URL-safe token material.</summary>
public static class TokenGenerator
{
    public static string NewToken(int bytes = 32) =>
        Base64Url.Encode(RandomNumberGenerator.GetBytes(bytes));

    public static string NewCode() => NewToken(24);
}

/// <summary>Base64url encoding without padding, per RFC 7515 §2.</summary>
public static class Base64Url
{
    public static string Encode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static string Encode(string text) => Encode(System.Text.Encoding.UTF8.GetBytes(text));

    public static byte[] Decode(string value)
    {
        var s = value.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
            case 0: break;
            default: throw new FormatException("Invalid base64url string.");
        }

        return Convert.FromBase64String(s);
    }
}
