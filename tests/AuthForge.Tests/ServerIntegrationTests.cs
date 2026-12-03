using System.Net;
using System.Text;
using System.Text.Json;
using AuthForge.Core;
using AuthForge.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;

namespace AuthForge.Tests;

/// <summary>
/// End-to-end tests against the real app, hosted in-process on TestServer.
/// TestServer is in-memory (no sockets): the sandbox blocks loopback TCP from
/// .NET's HttpClient, so Kestrel-over-TCP tests cannot run here.
/// </summary>
public sealed class ServerIntegrationTests
{
    private static async Task WithServer(Func<HttpClient, string, Task> body)
    {
        const string issuerUrl = "http://127.0.0.1:5299";
        var store = new InMemoryAuthStore();
        store.SaveUser(new User { Username = "alice", PasswordHash = PasswordHasher.Hash("wonderland") });
        store.SaveClient(new OAuthClient
        {
            ClientId = "demo-app",
            RedirectUris = new List<string> { "http://localhost:8080/callback" },
            AllowedScopes = new List<string> { "openid", "profile", "read" },
        });
        store.SaveClient(new OAuthClient
        {
            ClientId = "demo-service",
            SecretHash = PasswordHasher.Hash("demo-service-secret"),
            RedirectUris = new List<string> { "http://localhost:8080/callback" },
            AllowedScopes = new List<string> { "read", "write" },
        });

        var issuer = SigningKeys.GetOrCreate(store);
        var service = new AuthorizationService(store, issuer, issuerUrl, new SystemClock());

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        var app = builder.Build();
        ServerHost.ConfigureApp(app, service, issuer, store, issuerUrl);
        await app.StartAsync();
        try
        {
            using var http = app.GetTestServer().CreateClient();
            http.BaseAddress = new Uri(issuerUrl);
            await body(http, issuerUrl);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    [Fact]
    public async Task HealthMetadataAndJwks()
    {
        await WithServer(async (http, issuerUrl) =>
        {
            var health = await http.GetStringAsync("/health");
            Assert.Contains("\"status\":\"ok\"", health);

            var metadata = JsonDocument.Parse(await http.GetStringAsync("/.well-known/oauth-authorization-server"));
            Assert.Equal(issuerUrl, metadata.RootElement.GetProperty("issuer").GetString());
            Assert.Equal(issuerUrl + "/authorize", metadata.RootElement.GetProperty("authorization_endpoint").GetString());
            Assert.Equal(issuerUrl + "/token", metadata.RootElement.GetProperty("token_endpoint").GetString());
            Assert.Contains("S256", metadata.RootElement.GetProperty("code_challenge_methods_supported")[0].GetString());

            var jwks = JsonDocument.Parse(await http.GetStringAsync("/jwks"));
            Assert.Equal("RSA", jwks.RootElement.GetProperty("keys")[0].GetProperty("kty").GetString());
        });
    }

    [Fact]
    public async Task FullAuthorizationCodeFlowOverHttp()
    {
        await WithServer(async (http, _) =>
        {
            var (verifier, challenge) = Pkce.Generate();
            var authorizeUrl = "/authorize?response_type=code&client_id=demo-app" +
                "&redirect_uri=http://localhost:8080/callback&scope=openid%20read&state=xyz" +
                $"&code_challenge={challenge}&code_challenge_method=S256";

            var loginPage = await http.GetAsync(authorizeUrl);
            Assert.Equal(HttpStatusCode.OK, loginPage.StatusCode);
            Assert.Contains("Sign in", await loginPage.Content.ReadAsStringAsync());

            var loginForm = new Dictionary<string, string>
            {
                ["client_id"] = "demo-app",
                ["redirect_uri"] = "http://localhost:8080/callback",
                ["scope"] = "openid read",
                ["state"] = "xyz",
                ["code_challenge"] = challenge,
                ["code_challenge_method"] = "S256",
                ["username"] = "alice",
                ["password"] = "wonderland",
            };
            var login = await http.PostAsync("/authorize", new FormUrlEncodedContent(loginForm));
            Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
            var location = login.Headers.Location!.ToString();
            Assert.StartsWith("http://localhost:8080/callback?code=", location);
            Assert.Contains("state=xyz", location);

            var code = location.Split("code=")[1].Split('&')[0];
            var tokenForm = new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = code,
                ["redirect_uri"] = "http://localhost:8080/callback",
                ["code_verifier"] = verifier,
                ["client_id"] = "demo-app",
            };
            var tokenResponse = await http.PostAsync("/token", new FormUrlEncodedContent(tokenForm));
            Assert.Equal(HttpStatusCode.OK, tokenResponse.StatusCode);
            var tokens = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
            Assert.Equal("Bearer", tokens.RootElement.GetProperty("token_type").GetString());
            Assert.True(tokens.RootElement.TryGetProperty("refresh_token", out JsonElement _));
        });
    }

    [Fact]
    public async Task BadRedirectUriRendersErrorPage()
    {
        await WithServer(async (http, _) =>
        {
            var response = await http.GetAsync("/authorize?response_type=code&client_id=demo-app" +
                "&redirect_uri=http://evil.example/callback&scope=read");
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Contains("redirect_uri", await response.Content.ReadAsStringAsync());
        });
    }

    [Fact]
    public async Task ClientCredentialsOverHttpWithBasicAuth()
    {
        await WithServer(async (http, _) =>
        {
            var request = new HttpRequestMessage(HttpMethod.Post, "/token")
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["grant_type"] = "client_credentials",
                    ["scope"] = "read",
                }),
            };
            var credentials = Convert.ToBase64String(Encoding.UTF8.GetBytes("demo-service:demo-service-secret"));
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", credentials);

            var ok = await http.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
            var tokens = JsonDocument.Parse(await ok.Content.ReadAsStringAsync());
            Assert.Equal("Bearer", tokens.RootElement.GetProperty("token_type").GetString());

            var badRequest = new HttpRequestMessage(HttpMethod.Post, "/token")
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["grant_type"] = "client_credentials",
                    ["scope"] = "read",
                }),
            };
            var badCredentials = Convert.ToBase64String(Encoding.UTF8.GetBytes("demo-service:wrong"));
            badRequest.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", badCredentials);
            var denied = await http.SendAsync(badRequest);
            Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
            Assert.Contains("invalid_client", await denied.Content.ReadAsStringAsync());
        });
    }

    [Fact]
    public async Task IntrospectAndRevokeOverHttp()
    {
        await WithServer(async (http, _) =>
        {
            var tokenForm = new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["scope"] = "read",
                ["client_id"] = "demo-service",
                ["client_secret"] = "demo-service-secret",
            };
            var tokenResponse = await http.PostAsync("/token", new FormUrlEncodedContent(tokenForm));
            var tokens = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
            var accessToken = tokens.RootElement.GetProperty("access_token").GetString()!;

            var introspectForm = new Dictionary<string, string>
            {
                ["token"] = accessToken,
                ["client_id"] = "demo-service",
                ["client_secret"] = "demo-service-secret",
            };
            var introspect = await http.PostAsync("/introspect", new FormUrlEncodedContent(introspectForm));
            Assert.Contains("\"active\":true", await introspect.Content.ReadAsStringAsync());

            var revokeForm = new Dictionary<string, string>
            {
                ["token"] = accessToken,
                ["token_type_hint"] = "access_token",
                ["client_id"] = "demo-service",
                ["client_secret"] = "demo-service-secret",
            };
            var revoke = await http.PostAsync("/revoke", new FormUrlEncodedContent(revokeForm));
            Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);

            var introspectAgain = await http.PostAsync("/introspect", new FormUrlEncodedContent(introspectForm));
            Assert.Contains("\"active\":false", await introspectAgain.Content.ReadAsStringAsync());
        });
    }
}
