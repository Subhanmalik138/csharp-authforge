namespace AuthForge.Core;

/// <summary>An OAuth2 error response (RFC 6749 §5.2). Carried as an exception so service methods stay linear.</summary>
public sealed class OAuthException : Exception
{
    public OAuthException(string error, string description, int httpStatus = 400)
        : base(description)
    {
        Error = error;
        Description = description;
        HttpStatus = httpStatus;
    }

    public string Error { get; }
    public string Description { get; }
    public int HttpStatus { get; }

    public Dictionary<string, string> ToResponse() => new()
    {
        ["error"] = Error,
        ["error_description"] = Description,
    };

    public static OAuthException InvalidRequest(string description) => new("invalid_request", description);
    public static OAuthException InvalidClient(string description) => new("invalid_client", description, 401);
    public static OAuthException InvalidGrant(string description) => new("invalid_grant", description);
    public static OAuthException InvalidScope(string description) => new("invalid_scope", description);
    public static OAuthException UnsupportedGrantType(string description) => new("unsupported_grant_type", description);
    public static OAuthException UnsupportedResponseType(string description) => new("unsupported_response_type", description);
    public static OAuthException ServerError(string description) => new("server_error", description, 500);
}

/// <summary>
/// The persistence seam. The server uses a JSON file store; tests use the
/// in-memory implementation. All operations are synchronous and guarded by a
/// single lock inside each implementation — this is an authorization server,
/// not a hot path, and correctness beats throughput here.
/// </summary>
public interface IAuthStore
{
    // Clients
    OAuthClient? GetClient(string clientId);
    IReadOnlyList<OAuthClient> ListClients();
    void SaveClient(OAuthClient client);
    bool DeleteClient(string clientId);

    // Users
    User? GetUser(string username);
    IReadOnlyList<User> ListUsers();
    void SaveUser(User user);
    bool DeleteUser(string username);

    // Authorization codes (single-use, short-lived)
    void SaveCode(AuthorizationCode code);
    AuthorizationCode? TakeCode(string code); // removes and returns, null when absent
    void PurgeExpiredCodes(DateTimeOffset now);

    // Refresh tokens
    void SaveRefreshToken(RefreshToken token);
    RefreshToken? GetRefreshToken(string token);
    IReadOnlyList<RefreshToken> ListRefreshTokensForFamily(string familyId);
    void RevokeRefreshTokenFamily(string familyId);
    void RevokeRefreshToken(string token);

    // Revoked access-token ids (for introspection after revocation)
    void RevokeAccessToken(string tokenId);
    bool IsAccessTokenRevoked(string tokenId);

    // Signing key persistence
    string? GetSigningKeyPem();
    void SaveSigningKeyPem(string pem);
}

/// <summary>In-memory store for tests and for embedding the server in-process.</summary>
public sealed class InMemoryAuthStore : IAuthStore
{
    private readonly object _lock = new();
    private readonly Dictionary<string, OAuthClient> _clients = new(StringComparer.Ordinal);
    private readonly Dictionary<string, User> _users = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, AuthorizationCode> _codes = new(StringComparer.Ordinal);
    private readonly Dictionary<string, RefreshToken> _refreshTokens = new(StringComparer.Ordinal);
    private readonly HashSet<string> _revokedAccessTokens = new(StringComparer.Ordinal);
    private string? _signingKeyPem;

    public OAuthClient? GetClient(string clientId)
    {
        lock (_lock) return _clients.TryGetValue(clientId, out var c) ? c : null;
    }

    public IReadOnlyList<OAuthClient> ListClients()
    {
        lock (_lock) return _clients.Values.OrderBy(c => c.ClientId).ToList();
    }

    public void SaveClient(OAuthClient client)
    {
        lock (_lock) _clients[client.ClientId] = client;
    }

    public bool DeleteClient(string clientId)
    {
        lock (_lock) return _clients.Remove(clientId);
    }

    public User? GetUser(string username)
    {
        lock (_lock) return _users.TryGetValue(username, out var u) ? u : null;
    }

    public IReadOnlyList<User> ListUsers()
    {
        lock (_lock) return _users.Values.OrderBy(u => u.Username).ToList();
    }

    public void SaveUser(User user)
    {
        lock (_lock) _users[user.Username] = user;
    }

    public bool DeleteUser(string username)
    {
        lock (_lock) return _users.Remove(username);
    }

    public void SaveCode(AuthorizationCode code)
    {
        lock (_lock) _codes[code.Code] = code;
    }

    public AuthorizationCode? TakeCode(string code)
    {
        lock (_lock) return _codes.Remove(code, out var c) ? c : null;
    }

    public void PurgeExpiredCodes(DateTimeOffset now)
    {
        lock (_lock)
        {
            foreach (var key in _codes.Where(kv => kv.Value.ExpiresAt <= now).Select(kv => kv.Key).ToList())
            {
                _codes.Remove(key);
            }
        }
    }

    public void SaveRefreshToken(RefreshToken token)
    {
        lock (_lock) _refreshTokens[token.Token] = token;
    }

    public RefreshToken? GetRefreshToken(string token)
    {
        lock (_lock) return _refreshTokens.TryGetValue(token, out var t) ? t : null;
    }

    public IReadOnlyList<RefreshToken> ListRefreshTokensForFamily(string familyId)
    {
        lock (_lock) return _refreshTokens.Values.Where(t => t.FamilyId == familyId).ToList();
    }

    public void RevokeRefreshTokenFamily(string familyId)
    {
        lock (_lock)
        {
            foreach (var token in _refreshTokens.Values.Where(t => t.FamilyId == familyId))
            {
                token.Revoked = true;
            }
        }
    }

    public void RevokeRefreshToken(string token)
    {
        lock (_lock)
        {
            if (_refreshTokens.TryGetValue(token, out var t))
            {
                t.Revoked = true;
            }
        }
    }

    public void RevokeAccessToken(string tokenId)
    {
        lock (_lock) _revokedAccessTokens.Add(tokenId);
    }

    public bool IsAccessTokenRevoked(string tokenId)
    {
        lock (_lock) return _revokedAccessTokens.Contains(tokenId);
    }

    public string? GetSigningKeyPem()
    {
        lock (_lock) return _signingKeyPem;
    }

    public void SaveSigningKeyPem(string pem)
    {
        lock (_lock) _signingKeyPem = pem;
    }
}
