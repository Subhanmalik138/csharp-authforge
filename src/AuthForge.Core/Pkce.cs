using System.Security.Cryptography;
using System.Text;

namespace AuthForge.Core;

/// <summary>
/// Proof Key for Code Exchange (RFC 7636). A public client proves it is the
/// same party that started the authorization request by presenting the
/// verifier whose SHA-256 hash matches the challenge sent up front.
/// </summary>
public static class Pkce
{
    private const string VerifierAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

    /// <summary>Generates a fresh verifier/challenge pair (S256).</summary>
    public static (string Verifier, string Challenge) Generate()
    {
        var verifier = GenerateVerifier();
        return (verifier, ComputeChallenge(verifier, "S256"));
    }

    public static string GenerateVerifier()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        var chars = new char[43];
        for (var i = 0; i < chars.Length; i++)
        {
            chars[i] = VerifierAlphabet[bytes[i] % VerifierAlphabet.Length];
        }

        return new string(chars);
    }

    /// <summary>S256 challenge = BASE64URL(SHA256(verifier)); plain passes through.</summary>
    public static string ComputeChallenge(string verifier, string method) => method switch
    {
        "S256" => Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))),
        "plain" => verifier,
        _ => throw new ArgumentException($"Unsupported code_challenge_method '{method}'.", nameof(method)),
    };

    /// <summary>True when the verifier matches the stored challenge. Constant-time.</summary>
    public static bool Verify(string? verifier, string? challenge, string method)
    {
        if (challenge is null)
        {
            return true; // no challenge was requested: nothing to prove
        }

        if (verifier is null || !IsValidVerifier(verifier))
        {
            return false;
        }

        var expected = ComputeChallenge(verifier, method);
        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(expected), Encoding.ASCII.GetBytes(challenge));
    }

    /// <summary>RFC 7636 §4.1: 43–128 chars from the unreserved set.</summary>
    public static bool IsValidVerifier(string verifier) =>
        verifier.Length is >= 43 and <= 128 &&
        verifier.All(c => VerifierAlphabet.Contains(c));

    public static bool IsValidMethod(string? method) => method is null or "S256" or "plain";
}
