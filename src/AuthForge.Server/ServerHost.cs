using System.Net;
using System.Text;
using AuthForge.Core;

namespace AuthForge.Server;

/// <summary>
/// The HTTP transport for <see cref="AuthorizationService"/>, built on Kestrel
/// minimal APIs. All decisions live in the service (unit-testable without a
/// socket); this class only maps requests onto it and renders responses.
/// No session cookies: the login form re-posts the authorize parameters as
/// hidden fields, so the authorize flow is stateless between the two requests.
/// </summary>
public static class ServerHost
{
    /// <summary>Builds the app around a service, bound to <paramref name="issuerUrl"/>.</summary>
    public static WebApplication CreateApp(AuthorizationService service, JwtIssuer issuer, IAuthStore store, string issuerUrl)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls(issuerUrl);
        var app = builder.Build();
        ConfigureApp(app, service, issuer, store, issuerUrl);
        return app;
    }

    /// <summary>Maps every endpoint onto an already-built app. Tests build the app with TestServer and call this directly.</summary>
    public static void ConfigureApp(WebApplication app, AuthorizationService service, JwtIssuer issuer, IAuthStore store, string issuerUrl)
    {
        app.MapGet("/", () => Results.Text(LandingPage(issuerUrl), "text/html"));

        app.MapGet("/health", () => Results.Json(new
        {
            status = "ok",
            clients = store.ListClients().Count,
            users = store.ListUsers().Count,
        }));

        app.MapGet("/.well-known/oauth-authorization-server", () => Results.Json(new Dictionary<string, object>
        {
            ["issuer"] = issuerUrl,
            ["authorization_endpoint"] = issuerUrl + "/authorize",
            ["token_endpoint"] = issuerUrl + "/token",
            ["jwks_uri"] = issuerUrl + "/jwks",
            ["introspection_endpoint"] = issuerUrl + "/introspect",
            ["revocation_endpoint"] = issuerUrl + "/revoke",
            ["response_types_supported"] = new[] { "code" },
            ["grant_types_supported"] = new[] { "authorization_code", "client_credentials", "refresh_token" },
            ["code_challenge_methods_supported"] = new[] { "S256", "plain" },
            ["token_endpoint_auth_methods_supported"] = new[] { "client_secret_basic", "client_secret_post", "none" },
            ["revocation_endpoint_auth_methods_supported"] = new[] { "client_secret_basic", "client_secret_post", "none" },
            ["introspection_endpoint_auth_methods_supported"] = new[] { "client_secret_basic", "client_secret_post", "none" },
            ["scopes_supported"] = ScopeRegistry.KnownScopes.Keys.ToArray(),
        }));

        app.MapGet("/jwks", () => Results.Text(issuer.JwksJson(), "application/json"));
        app.MapGet("/.well-known/jwks.json", () => Results.Text(issuer.JwksJson(), "application/json"));

        app.MapGet("/authorize", (HttpRequest request) =>
        {
            var q = request.Query;
            var error = ValidateAuthorizeRequest(store, q["response_type"], q["client_id"], q["redirect_uri"],
                ParseScopes(q["scope"]), q["code_challenge"].ToString(), q["code_challenge_method"]);
            if (error is not null)
            {
                return Results.Text(ErrorPage(error), "text/html", statusCode: 400);
            }

            return Results.Text(LoginPage(
                q["client_id"]!, q["redirect_uri"]!, q["scope"].ToString(),
                q["state"].ToString(), q["code_challenge"].ToString(), q["code_challenge_method"].ToString()),
                "text/html");
        });

        app.MapPost("/authorize", async (HttpRequest request) =>
        {
            var form = await request.ReadFormAsync();
            var clientId = form["client_id"].ToString();
            var redirectUri = form["redirect_uri"].ToString();
            var scope = form["scope"].ToString();
            var state = form["state"].ToString();

            // The redirect target must be validated before any error is sent back to it.
            var error = ValidateAuthorizeRequest(store, "code", clientId, redirectUri, ParseScopes(scope), form["code_challenge"].ToString(), form["code_challenge_method"]);
            if (error is not null)
            {
                return Results.Text(ErrorPage(error), "text/html", statusCode: 400);
            }

            try
            {
                var code = service.Authorize(
                    clientId, redirectUri,
                    form["username"].ToString(), form["password"].ToString(),
                    ParseScopes(scope),
                    NullIfEmpty(form["code_challenge"]),
                    NullIfEmpty(form["code_challenge_method"]));
                return Results.Redirect(BuildRedirect(redirectUri, new Dictionary<string, string>
                {
                    ["code"] = code.Code,
                    ["state"] = state,
                }));
            }
            catch (OAuthException ex)
            {
                // Errors after validation go back to the client (RFC 6749 §4.1.2.1).
                return Results.Redirect(BuildRedirect(redirectUri, new Dictionary<string, string>
                {
                    ["error"] = ex.Error,
                    ["error_description"] = ex.Description,
                    ["state"] = state,
                }));
            }
        });

        app.MapPost("/token", async (HttpRequest request) =>
        {
            var form = await request.ReadFormAsync();
            var (clientId, clientSecret) = ReadClientAuth(request, form);
            try
            {
                var grantType = form["grant_type"].ToString();
                TokenResponse response = grantType switch
                {
                    "authorization_code" => service.ExchangeCode(
                        clientId, clientSecret,
                        form["code"].ToString(), form["redirect_uri"].ToString(),
                        NullIfEmpty(form["code_verifier"])),
                    "client_credentials" => service.ClientCredentials(
                        clientId, clientSecret, ParseScopes(form["scope"])),
                    "refresh_token" => service.Refresh(
                        clientId, clientSecret,
                        form["refresh_token"].ToString(),
                        form.TryGetValue("scope", out var s) ? ParseScopes(s.ToString()) : null),
                    _ => throw OAuthException.UnsupportedGrantType($"grant_type '{grantType}' is not supported."),
                };
                return Results.Json(TokenJson(response));
            }
            catch (OAuthException ex)
            {
                return Results.Json(ex.ToResponse(), statusCode: ex.HttpStatus);
            }
        });

        app.MapPost("/introspect", async (HttpRequest request) =>
        {
            var form = await request.ReadFormAsync();
            var (clientId, clientSecret) = ReadClientAuth(request, form);
            try
            {
                service.AuthenticateClient(clientId, clientSecret);
                return Results.Json(service.Introspect(form["token"].ToString()));
            }
            catch (OAuthException ex)
            {
                return Results.Json(ex.ToResponse(), statusCode: ex.HttpStatus);
            }
        });

        app.MapPost("/revoke", async (HttpRequest request) =>
        {
            var form = await request.ReadFormAsync();
            var (clientId, clientSecret) = ReadClientAuth(request, form);
            try
            {
                service.AuthenticateClient(clientId, clientSecret);
                service.Revoke(form["token"].ToString(), NullIfEmpty(form["token_type_hint"]));
                return Results.StatusCode(200);
            }
            catch (OAuthException ex)
            {
                return Results.Json(ex.ToResponse(), statusCode: ex.HttpStatus);
            }
        });
    }

    /// <summary>Parses CLI args and serves until cancelled. The signing key is generated on first start and persisted in the data dir.</summary>
    public static async Task<int> RunAsync(string[] args, CancellationToken cancellationToken = default)
    {
        var port = GetOption(args, "--port", Environment.GetEnvironmentVariable("AUTHFORGE_PORT") ?? "5299");
        var dataDir = GetOption(args, "--data", Environment.GetEnvironmentVariable("AUTHFORGE_DATA") ?? "authforge-data");
        var bind = GetOption(args, "--bind", "127.0.0.1");

        if (!int.TryParse(port, out var portNumber) || portNumber is < 1 or > 65535)
        {
            Console.Error.WriteLine("error: --port must be a number between 1 and 65535.");
            return 2;
        }

        var host = bind == "0.0.0.0" ? "localhost" : bind;
        var issuerUrl = $"http://{host}:{portNumber}";

        var store = new JsonFileStore(dataDir);
        var issuer = SigningKeys.GetOrCreate(store);
        var service = new AuthorizationService(store, issuer, issuerUrl, new SystemClock());

        var app = CreateApp(service, issuer, store, issuerUrl);
        Console.WriteLine($"AuthForge listening on {issuerUrl} (data: {Path.GetFullPath(dataDir)})");
        Console.WriteLine($"  authorize: {issuerUrl}/authorize   token: {issuerUrl}/token");
        Console.WriteLine($"  metadata:  {issuerUrl}/.well-known/oauth-authorization-server");
        await app.RunAsync(cancellationToken);
        return 0;
    }

    // -- Request validation ------------------------------------------------------

    /// <summary>Checks the parts of an authorize request that must hold before any redirect is safe. Returns an error message or null.</summary>
    private static string? ValidateAuthorizeRequest(IAuthStore store, string? responseType, string? clientId, string? redirectUri, IReadOnlyList<string> scopes, string? codeChallenge, string? codeChallengeMethod)
    {
        if (responseType != "code")
        {
            return $"Unsupported response_type '{responseType}': only 'code' is supported.";
        }

        var client = string.IsNullOrEmpty(clientId) ? null : store.GetClient(clientId);
        if (client is null)
        {
            return $"Unknown client '{clientId}'.";
        }

        if (string.IsNullOrEmpty(redirectUri) || !client.RedirectUris.Contains(redirectUri, StringComparer.Ordinal))
        {
            return "redirect_uri does not match any registered redirect URI.";
        }

        if (!ScopeRegistry.IsAllowed(client, scopes, out var badScope))
        {
            return $"Scope '{badScope}' is not allowed for this client.";
        }

        if (!Pkce.IsValidMethod(codeChallengeMethod))
        {
            return $"Unsupported code_challenge_method '{codeChallengeMethod}'.";
        }

        if (client.IsPublic && string.IsNullOrEmpty(codeChallenge))
        {
            return "Public clients must send a code_challenge (PKCE).";
        }

        return null;
    }

    /// <summary>Client authentication: HTTP Basic wins, form fields are the fallback (RFC 6749 §2.3).</summary>
    private static (string ClientId, string? ClientSecret) ReadClientAuth(HttpRequest request, IFormCollection form)
    {
        var authorization = request.Headers.Authorization.ToString();
        if (authorization.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(authorization["Basic ".Length..].Trim()));
                var colon = decoded.IndexOf(':');
                if (colon >= 0)
                {
                    return (decoded[..colon], decoded[(colon + 1)..]);
                }
            }
            catch (FormatException)
            {
                // fall through to form auth; AuthenticateClient will reject it
            }
        }

        return (form["client_id"].ToString(), NullIfEmpty(form["client_secret"]));
    }

    private static IReadOnlyList<string> ParseScopes(string? scope) =>
        string.IsNullOrWhiteSpace(scope)
            ? Array.Empty<string>()
            : scope.Split(' ', StringSplitOptions.RemoveEmptyEntries);

    private static string? NullIfEmpty(string? value) => string.IsNullOrEmpty(value) ? null : value;

    private static Dictionary<string, object?> TokenJson(TokenResponse response)
    {
        var json = new Dictionary<string, object?>
        {
            ["access_token"] = response.AccessToken,
            ["token_type"] = response.TokenType,
            ["expires_in"] = response.ExpiresIn,
            ["scope"] = response.Scope,
        };
        if (response.RefreshToken is not null)
        {
            json["refresh_token"] = response.RefreshToken;
        }

        return json;
    }

    private static string BuildRedirect(string redirectUri, Dictionary<string, string> parameters)
    {
        var separator = redirectUri.Contains('?') ? "&" : "?";
        var query = string.Join("&", parameters
            .Where(kv => !string.IsNullOrEmpty(kv.Value))
            .Select(kv => $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}"));
        return redirectUri + separator + query;
    }

    // -- Pages -------------------------------------------------------------------

    private static string Html(string title, string body) =>
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
        $"<title>{WebUtility.HtmlEncode(title)} — AuthForge</title>" +
        "<style>body{font-family:system-ui,sans-serif;max-width:640px;margin:3rem auto;padding:0 1rem;color:#1a1a1a}" +
        "input,button{font:inherit;padding:.5rem;margin:.25rem 0;width:100%;box-sizing:border-box}" +
        "button{background:#111;color:#fff;border:0;cursor:pointer}code{background:#f0f0f0;padding:.1rem .3rem}</style>" +
        $"</head><body>{body}</body></html>";

    private static string LoginPage(string clientId, string redirectUri, string scope, string state, string challenge, string challengeMethod) =>
        Html("Sign in — AuthForge",
            $"<h1>Sign in to continue</h1><p>Application <code>{WebUtility.HtmlEncode(clientId)}</code> is requesting access" +
            (string.IsNullOrEmpty(scope) ? "." : $" with scopes <code>{WebUtility.HtmlEncode(scope)}</code>.") +
            "</p><form method=\"post\" action=\"/authorize\">" +
            $"<input type=\"hidden\" name=\"client_id\" value=\"{WebUtility.HtmlEncode(clientId)}\">" +
            $"<input type=\"hidden\" name=\"redirect_uri\" value=\"{WebUtility.HtmlEncode(redirectUri)}\">" +
            $"<input type=\"hidden\" name=\"scope\" value=\"{WebUtility.HtmlEncode(scope)}\">" +
            $"<input type=\"hidden\" name=\"state\" value=\"{WebUtility.HtmlEncode(state)}\">" +
            $"<input type=\"hidden\" name=\"code_challenge\" value=\"{WebUtility.HtmlEncode(challenge)}\">" +
            $"<input type=\"hidden\" name=\"code_challenge_method\" value=\"{WebUtility.HtmlEncode(challengeMethod)}\">" +
            "<label>Username<br><input name=\"username\" autocomplete=\"username\" required></label>" +
            "<label>Password<br><input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>" +
            "<button type=\"submit\">Sign in and authorize</button></form>");

    private static string ErrorPage(string message) =>
        Html("Authorization error — AuthForge",
            $"<h1>Authorization error</h1><p>{WebUtility.HtmlEncode(message)}</p>" +
            "<p>Check the client registration (client id, redirect URI, scopes) and try again.</p>");

    private static string LandingPage(string issuerUrl) =>
        Html("AuthForge",
            "<h1>AuthForge</h1><p>A zero-dependency OAuth2 authorization server.</p>" +
            "<ul>" +
            $"<li><code>GET /authorize</code> — authorization code + PKCE</li>" +
            $"<li><code>POST /token</code> — authorization_code, client_credentials, refresh_token</li>" +
            $"<li><code>POST /introspect</code> — RFC 7662 token introspection</li>" +
            $"<li><code>POST /revoke</code> — RFC 7009 token revocation</li>" +
            $"<li><code>GET /jwks</code> — RS256 public key</li>" +
            $"<li><code>GET /.well-known/oauth-authorization-server</code> — RFC 8414 metadata</li>" +
            "</ul>" +
            $"<p>Register clients and users with the CLI: <code>authforge client add</code>, <code>authforge user add</code>. " +
            $"Full walkthrough in the README: <code>{WebUtility.HtmlEncode(issuerUrl)}</code></p>");

    private static string GetOption(string[] args, string name, string fallback)
    {
        for (var i = 0; i + 1 < args.Length; i++)
        {
            if (args[i] == name)
            {
                return args[i + 1];
            }
        }

        return fallback;
    }
}
