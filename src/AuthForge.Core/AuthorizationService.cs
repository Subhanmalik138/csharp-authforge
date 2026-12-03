namespace AuthForge.Core;

/// <summary>The tokens returned by a successful grant, serialized as the RFC 6749 §5.1 JSON body.</summary>
public sealed record TokenResponse(
    string AccessToken,
    string TokenType,
    int ExpiresIn,
    string? RefreshToken,
    string Scope);

/// <summary>
/// Loads the RSA signing key from the store, generating and persisting a fresh
/// 2048-bit key on first use so tokens stay verifiable across restarts.
/// </summary>
public static class SigningKeys
{
    public static JwtIssuer GetOrCreate(IAuthStore store)
    {
        var pem = store.GetSigningKeyPem();
        if (pem is null)
        {
            var (key, keyId) = JwtIssuer.GenerateKey();
            var issuer = new JwtIssuer(key, keyId);
            store.SaveSigningKeyPem(issuer.ExportPrivateKeyPem());
            return issuer;
        }

        var existing = JwtIssuer.ImportPrivateKeyPem(pem);
        var parameters = existing.ExportParameters(false);
        var fingerprint = System.Security.Cryptography.SHA256.HashData(parameters.Modulus!);
        return new JwtIssuer(existing, Base64Url.Encode(fingerprint)[..16]);
    }
}

/// <summary>
/// The authorization server's brain: authorization codes, the three grants,
/// refresh rotation with reuse detection, introspection, and revocation.
/// Transport-agnostic — the HTTP layer only maps requests onto these methods
/// and renders <see cref="OAuthException"/> as the RFC error body.
/// </summary>
public sealed class AuthorizationService
{
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan AccessTokenLifetime = TimeSpan.FromHours(1);
    public static readonly TimeSpan RefreshTokenLifetime = TimeSpan.FromDays(30);

    private readonly IAuthStore _store;
    private readonly JwtIssuer _issuer;
    private readonly string _issuerUrl;
    private readonly IClock _clock;

    public AuthorizationService(IAuthStore store, JwtIssuer issuer, string issuerUrl, IClock clock)
    {
        _store = store;
        _issuer = issuer;
        _issuerUrl = issuerUrl;
        _clock = clock;
    }

    // -- Authorization endpoint -------------------------------------------------

    /// <summary>
    /// Validates an authorization request, authenticates the resource owner, and
    /// issues a single-use code. Public clients must send a PKCE challenge;
    /// confidential clients may rely on their secret at the token endpoint.
    /// </summary>
    public AuthorizationCode Authorize(
        string clientId,
        string redirectUri,
        string username,
        string password,
        IReadOnlyList<string> scopes,
        string? codeChallenge,
        string? codeChallengeMethod,
        string responseType = "code")
    {
        if (responseType != "code")
        {
            throw OAuthException.UnsupportedResponseType($"response_type '{responseType}' is not supported; only 'code'.");
        }

        var client = _store.GetClient(clientId)
            ?? throw OAuthException.InvalidRequest($"Unknown client '{clientId}'.");
        if (!client.RedirectUris.Contains(redirectUri, StringComparer.Ordinal))
        {
            throw OAuthException.InvalidRequest("redirect_uri does not match any registered redirect URI.");
        }

        if (!ScopeRegistry.IsAllowed(client, scopes, out var badScope))
        {
            throw OAuthException.InvalidScope($"Scope '{badScope}' is not allowed for this client.");
        }

        if (!Pkce.IsValidMethod(codeChallengeMethod))
        {
            throw OAuthException.InvalidRequest($"Unsupported code_challenge_method '{codeChallengeMethod}'.");
        }

        if (client.IsPublic && codeChallenge is null)
        {
            throw OAuthException.InvalidRequest("Public clients must send a code_challenge (PKCE).");
        }

        var user = _store.GetUser(username);
        if (user is null || !PasswordHasher.Verify(password, user.PasswordHash))
        {
            throw new OAuthException("access_denied", "Invalid username or password.", 401);
        }

        var code = new AuthorizationCode
        {
            Code = TokenGenerator.NewCode(),
            ClientId = clientId,
            RedirectUri = redirectUri,
            Username = username,
            Scopes = scopes.ToList(),
            CodeChallenge = codeChallenge,
            CodeChallengeMethod = codeChallengeMethod ?? "plain",
            ExpiresAt = _clock.UtcNow.Add(CodeLifetime),
        };
        _store.SaveCode(code);
        return code;
    }

    // -- Token endpoint ---------------------------------------------------------

    /// <summary>Authenticates a client for the token endpoint. Public clients send no secret.</summary>
    public OAuthClient AuthenticateClient(string clientId, string? clientSecret)
    {
        var client = _store.GetClient(clientId)
            ?? throw OAuthException.InvalidClient("Unknown client.");
        if (client.IsPublic)
        {
            if (clientSecret is not null)
            {
                throw OAuthException.InvalidClient("Public clients must not send a client_secret.");
            }

            return client;
        }

        if (clientSecret is null || !PasswordHasher.Verify(clientSecret, client.SecretHash!))
        {
            throw OAuthException.InvalidClient("Invalid client credentials.");
        }

        return client;
    }

    /// <summary>
    /// Exchanges an authorization code for tokens (RFC 6749 §4.1.3), verifying
    /// PKCE when a challenge was registered (RFC 7636 §4.6). A missing verifier
    /// for a challenged code is an invalid_grant, not a crash.
    /// </summary>
    public TokenResponse ExchangeCode(string clientId, string? clientSecret, string code, string redirectUri, string? codeVerifier = null)
    {
        var client = AuthenticateClient(clientId, clientSecret);
        _store.PurgeExpiredCodes(_clock.UtcNow);
        var authCode = _store.TakeCode(code) ?? throw OAuthException.InvalidGrant("Invalid or expired authorization code.");
        if (authCode.Used || authCode.ExpiresAt <= _clock.UtcNow)
        {
            throw OAuthException.InvalidGrant("Authorization code has expired.");
        }

        if (authCode.ClientId != client.ClientId)
        {
            throw OAuthException.InvalidGrant("Authorization code was issued to a different client.");
        }

        if (authCode.RedirectUri != redirectUri)
        {
            throw OAuthException.InvalidGrant("redirect_uri does not match the authorization request.");
        }

        if (!Pkce.Verify(codeVerifier, authCode.CodeChallenge, authCode.CodeChallengeMethod))
        {
            throw OAuthException.InvalidGrant("PKCE code_verifier does not match the code_challenge.");
        }

        return IssueTokens(client, authCode.Username, authCode.Scopes, isClientCredentials: false);
    }

    /// <summary>Client credentials grant (RFC 6749 §4.4). No user, no refresh token.</summary>
    public TokenResponse ClientCredentials(string clientId, string? clientSecret, IReadOnlyList<string> scopes)
    {
        var client = AuthenticateClient(clientId, clientSecret);
        if (!ScopeRegistry.IsAllowed(client, scopes, out var badScope))
        {
            throw OAuthException.InvalidScope($"Scope '{badScope}' is not allowed for this client.");
        }

        return IssueTokens(client, client.ClientId, scopes, isClientCredentials: true);
    }

    /// <summary>
    /// Refresh grant (RFC 6749 §6). Rotates the refresh token: the old one is
    /// invalidated, and presenting an already-rotated token revokes the whole
    /// family — a stolen refresh token cannot be replayed silently.
    /// </summary>
    public TokenResponse Refresh(string clientId, string? clientSecret, string refreshToken, IReadOnlyList<string>? scopes)
    {
        var client = AuthenticateClient(clientId, clientSecret);
        var stored = _store.GetRefreshToken(refreshToken)
            ?? throw OAuthException.InvalidGrant("Invalid refresh token.");

        if (stored.Revoked && stored.ReplacedBy is not null)
        {
            // Reuse of a rotated token: the family may be compromised.
            _store.RevokeRefreshTokenFamily(stored.FamilyId);
            throw OAuthException.InvalidGrant("Refresh token reuse detected; the token family has been revoked.");
        }

        if (stored.Revoked || stored.ExpiresAt <= _clock.UtcNow)
        {
            throw OAuthException.InvalidGrant("Refresh token is expired or revoked.");
        }

        if (stored.ClientId != client.ClientId)
        {
            throw OAuthException.InvalidGrant("Refresh token was issued to a different client.");
        }

        var requested = scopes is null || scopes.Count == 0 ? stored.Scopes : scopes;
        if (requested.Except(stored.Scopes, StringComparer.Ordinal).Any())
        {
            throw OAuthException.InvalidScope("Requested scope exceeds the scope granted by the refresh token.");
        }

        var response = IssueTokens(client, stored.Username, requested, isClientCredentials: false, familyId: stored.FamilyId);
        stored.Revoked = true;
        stored.ReplacedBy = response.RefreshToken;
        _store.SaveRefreshToken(stored);
        return response;
    }

    // -- Introspection / revocation ----------------------------------------------

    /// <summary>Token introspection (RFC 7662). Unknown tokens report inactive, never an error.</summary>
    public Dictionary<string, object?> Introspect(string token)
    {
        // Access token (JWT)?
        if (token.Count(c => c == '.') == 2)
        {
            var validation = JwtValidator.Validate(token, _issuer.PublicKey, _issuerUrl, _issuerUrl, _clock);
            if (validation.Valid && validation.TokenId is not null && !_store.IsAccessTokenRevoked(validation.TokenId))
            {
                return new Dictionary<string, object?>
                {
                    ["active"] = true,
                    ["scope"] = string.Join(' ', validation.Scopes),
                    ["client_id"] = validation.ClientId,
                    ["username"] = validation.Subject,
                    ["token_type"] = "Bearer",
                    ["exp"] = validation.ExpiresAt,
                    ["iss"] = _issuerUrl,
                };
            }

            return new Dictionary<string, object?> { ["active"] = false };
        }

        // Refresh token (opaque)?
        var stored = _store.GetRefreshToken(token);
        if (stored is not null && !stored.Revoked && stored.ExpiresAt > _clock.UtcNow)
        {
            return new Dictionary<string, object?>
            {
                ["active"] = true,
                ["scope"] = string.Join(' ', stored.Scopes),
                ["client_id"] = stored.ClientId,
                ["username"] = stored.Username,
                ["token_type"] = "refresh_token",
                ["exp"] = stored.ExpiresAt.ToUnixTimeSeconds(),
                ["iss"] = _issuerUrl,
            };
        }

        return new Dictionary<string, object?> { ["active"] = false };
    }

    /// <summary>Token revocation (RFC 7009). Unknown tokens still succeed — revocation is idempotent.</summary>
    public void Revoke(string token, string? tokenTypeHint)
    {
        if (tokenTypeHint is "refresh_token" or null)
        {
            var stored = _store.GetRefreshToken(token);
            if (stored is not null)
            {
                _store.RevokeRefreshToken(token);
                return;
            }
        }

        if (tokenTypeHint is "access_token" or null && token.Count(c => c == '.') == 2)
        {
            var validation = JwtValidator.Validate(token, _issuer.PublicKey, _issuerUrl, _issuerUrl, _clock);
            if (validation is { Valid: true, TokenId: not null })
            {
                _store.RevokeAccessToken(validation.TokenId);
            }
        }
    }

    // -- Internals ---------------------------------------------------------------

    private TokenResponse IssueTokens(OAuthClient client, string subject, IReadOnlyList<string> scopes, bool isClientCredentials, string? familyId = null)
    {
        var accessToken = _issuer.Issue(
            _issuerUrl, subject, _issuerUrl, scopes, client.ClientId, AccessTokenLifetime, _clock);

        string? refreshToken = null;
        if (!isClientCredentials)
        {
            var token = new RefreshToken
            {
                Token = TokenGenerator.NewToken(),
                ClientId = client.ClientId,
                Username = subject,
                Scopes = scopes.ToList(),
                FamilyId = familyId ?? TokenGenerator.NewToken(16),
                ExpiresAt = _clock.UtcNow.Add(RefreshTokenLifetime),
            };
            _store.SaveRefreshToken(token);
            refreshToken = token.Token;
        }

        return new TokenResponse(
            accessToken, "Bearer", (int)AccessTokenLifetime.TotalSeconds, refreshToken, string.Join(' ', scopes));
    }
}
