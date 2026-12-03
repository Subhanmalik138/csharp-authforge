using AuthForge.Core;
using AuthForge.Server;

namespace AuthForge.Tests;

public sealed class JsonFileStoreTests
{
    private static string NewTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "authforge-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    [Fact]
    public void StateSurvivesReload()
    {
        var dir = NewTempDir();
        try
        {
            var store = new JsonFileStore(dir);
            store.SaveClient(new OAuthClient
            {
                ClientId = "persisted",
                RedirectUris = new List<string> { "http://localhost:8080/callback" },
                AllowedScopes = new List<string> { "read" },
            });
            store.SaveUser(new User { Username = "bob", PasswordHash = PasswordHasher.Hash("secret") });
            store.SaveSigningKeyPem("test-pem");

            var reloaded = new JsonFileStore(dir);
            var client = reloaded.GetClient("persisted");
            Assert.NotNull(client);
            Assert.Equal(new[] { "read" }, client.AllowedScopes);
            Assert.NotNull(reloaded.GetUser("bob"));
            Assert.Equal("test-pem", reloaded.GetSigningKeyPem());
            Assert.True(File.Exists(Path.Combine(dir, "authforge-state.json")));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void CodesAndRefreshTokensSurviveReload()
    {
        var dir = NewTempDir();
        try
        {
            var store = new JsonFileStore(dir);
            store.SaveCode(new AuthorizationCode
            {
                Code = "code-1",
                ClientId = "c",
                RedirectUri = "http://localhost:8080/callback",
                Username = "alice",
                Scopes = new List<string> { "read" },
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10),
            });
            store.SaveRefreshToken(new RefreshToken
            {
                Token = "rt-1",
                ClientId = "c",
                Username = "alice",
                Scopes = new List<string> { "read" },
                FamilyId = "fam-1",
                ExpiresAt = DateTimeOffset.UtcNow.AddDays(30),
            });

            var reloaded = new JsonFileStore(dir);
            Assert.NotNull(reloaded.TakeCode("code-1"));
            Assert.Null(reloaded.TakeCode("code-1")); // single-use, even across restarts
            Assert.NotNull(reloaded.GetRefreshToken("rt-1"));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void CorruptStateFileFailsLoudly()
    {
        var dir = NewTempDir();
        try
        {
            File.WriteAllText(Path.Combine(dir, "authforge-state.json"), "{ this is not json");
            Assert.Throws<InvalidOperationException>(() => new JsonFileStore(dir));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void DeleteRemovesClientAndUser()
    {
        var dir = NewTempDir();
        try
        {
            var store = new JsonFileStore(dir);
            store.SaveClient(new OAuthClient { ClientId = "gone", RedirectUris = new List<string>() });
            store.SaveUser(new User { Username = "gone", PasswordHash = "x" });
            Assert.True(store.DeleteClient("gone"));
            Assert.True(store.DeleteUser("gone"));
            Assert.False(store.DeleteClient("gone"));
            Assert.Null(new JsonFileStore(dir).GetClient("gone"));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
