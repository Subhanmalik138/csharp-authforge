using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AuthForge.Core;

/// <summary>
/// Minimal RS256 JWT issuer/validator built on the BCL only — no JWT library.
/// Access tokens are short-lived (default 1 hour) and carry the granted
/// scopes; the matching public key is published at <c>/jwks</c>.
/// </summary>
public sealed class JwtIssuer
{
    private readonly RSA _key;
    private readonly string _keyId;

    public JwtIssuer(RSA key, string keyId)
    {
        _key = key;
        _keyId = keyId;
    }

    /// <summary>Creates a fresh 2048-bit RSA key and a key id derived from its public half.</summary>
    public static (RSA Key, string KeyId) GenerateKey()
    {
        var key = RSA.Create(2048);
        var parameters = key.ExportParameters(false);
        var fingerprint = SHA256.HashData(parameters.Modulus!);
        return (key, Base64Url.Encode(fingerprint)[..16]);
    }

    public string KeyId => _keyId;

    /// <summary>The RSA key (public half is used for verification and JWKS).</summary>
    public RSA PublicKey => _key;

    /// <summary>Issues a signed access token. <paramref name="subject"/> is the username, or the client id for client-credentials tokens.</summary>
    public string Issue(string issuer, string subject, string audience, IEnumerable<string> scopes, string clientId, TimeSpan lifetime, IClock clock)
    {
        var now = clock.UtcNow;
        var header = new Dictionary<string, object>
        {
            ["alg"] = "RS256",
            ["typ"] = "JWT",
            ["kid"] = _keyId,
        };
        var payload = new Dictionary<string, object>
        {
            ["iss"] = issuer,
            ["sub"] = subject,
            ["aud"] = audience,
            ["client_id"] = clientId,
            ["scope"] = string.Join(' ', scopes),
            ["jti"] = TokenGenerator.NewToken(16),
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = now.Add(lifetime).ToUnixTimeSeconds(),
        };

        var encodedHeader = Base64Url.Encode(JsonSerializer.Serialize(header));
        var encodedPayload = Base64Url.Encode(JsonSerializer.Serialize(payload));
        var signingInput = $"{encodedHeader}.{encodedPayload}";
        var signature = _key.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{signingInput}.{Base64Url.Encode(signature)}";
    }

    /// <summary>Returns the public key as a JWKS document (RFC 7517).</summary>
    public string JwksJson()
    {
        var parameters = _key.ExportParameters(false);
        var jwk = new Dictionary<string, object>
        {
            ["kty"] = "RSA",
            ["use"] = "sig",
            ["alg"] = "RS256",
            ["kid"] = _keyId,
            ["n"] = Base64Url.Encode(parameters.Modulus!),
            ["e"] = Base64Url.Encode(parameters.Exponent!),
        };
        return JsonSerializer.Serialize(new Dictionary<string, object> { ["keys"] = new[] { jwk } });
    }

    /// <summary>Exports the private key as PEM so it survives restarts.</summary>
    public string ExportPrivateKeyPem() => _key.ExportPkcs8PrivateKeyPem();

    public static RSA ImportPrivateKeyPem(string pem)
    {
        var key = RSA.Create();
        key.ImportFromPem(pem);
        return key;
    }
}

/// <summary>The outcome of validating a JWT access token.</summary>
public sealed record JwtValidation(bool Valid, string? Subject, string? ClientId, IReadOnlyList<string> Scopes, long ExpiresAt, string? TokenId)
{
    public static JwtValidation Invalid => new(false, null, null, Array.Empty<string>(), 0, null);
}

/// <summary>Verifies RS256 tokens against a public key and an expected issuer.</summary>
public static class JwtValidator
{
    public static JwtValidation Validate(string token, RSA publicKey, string expectedIssuer, string expectedAudience, IClock clock)
    {
        try
        {
            var parts = token.Split('.');
            if (parts.Length != 3)
            {
                return JwtValidation.Invalid;
            }

            var header = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(Encoding.UTF8.GetString(Base64Url.Decode(parts[0])));
            if (header is null || !header.TryGetValue("alg", out var alg) || alg.GetString() != "RS256")
            {
                return JwtValidation.Invalid;
            }

            var signingInput = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
            var signature = Base64Url.Decode(parts[2]);
            if (!publicKey.VerifyData(signingInput, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
            {
                return JwtValidation.Invalid;
            }

            var payload = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(Encoding.UTF8.GetString(Base64Url.Decode(parts[1])));
            if (payload is null)
            {
                return JwtValidation.Invalid;
            }

            var iss = payload.TryGetValue("iss", out var issEl) ? issEl.GetString() : null;
            var aud = payload.TryGetValue("aud", out var audEl) ? audEl.GetString() : null;
            if (iss != expectedIssuer || aud != expectedAudience)
            {
                return JwtValidation.Invalid;
            }

            var exp = payload.TryGetValue("exp", out var expEl) ? expEl.GetInt64() : 0;
            if (exp <= clock.UtcNow.ToUnixTimeSeconds())
            {
                return JwtValidation.Invalid;
            }

            var sub = payload.TryGetValue("sub", out var subEl) ? subEl.GetString() : null;
            var clientId = payload.TryGetValue("client_id", out var cidEl) ? cidEl.GetString() : null;
            var scope = payload.TryGetValue("scope", out var scopeEl) ? scopeEl.GetString() ?? "" : "";
            var jti = payload.TryGetValue("jti", out var jtiEl) ? jtiEl.GetString() : null;
            var scopes = scope.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            return new JwtValidation(true, sub, clientId, scopes, exp, jti);
        }
        catch (Exception ex) when (ex is FormatException or JsonException or CryptographicException or InvalidOperationException)
        {
            return JwtValidation.Invalid;
        }
    }
}
