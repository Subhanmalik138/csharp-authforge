using System.Text.Json;
using AuthForge.Core;

namespace AuthForge.Server;

/// <summary>
/// File-backed <see cref="IAuthStore"/>: the whole state lives in one JSON
/// file, rewritten atomically (temp file + rename) after every mutation, so a
/// crash can never leave a torn half-written state behind.
/// </summary>
public sealed class JsonFileStore : IAuthStore
{
    private sealed class State
    {
        public List<OAuthClient> Clients { get; set; } = new();
        public List<User> Users { get; set; } = new();
        public List<AuthorizationCode> Codes { get; set; } = new();
        public List<RefreshToken> RefreshTokens { get; set; } = new();
        public List<string> RevokedAccessTokens { get; set; } = new();
        public string? SigningKeyPem { get; set; }
    }

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _path;
    private readonly object _lock = new();
    private readonly State _state;

    public JsonFileStore(string directory)
    {
        Directory.CreateDirectory(directory);
        _path = Path.Combine(directory, "authforge-state.json");
        _state = File.Exists(_path) ? Load() : new State();
    }

    private State Load()
    {
        try
        {
            var json = File.ReadAllText(_path);
            return JsonSerializer.Deserialize<State>(json, JsonOptions) ?? new State();
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException($"AuthForge state file '{_path}' is corrupt and cannot be loaded: {ex.Message}");
        }
    }

    private void Save()
    {
        var temp = _path + ".tmp-" + Guid.NewGuid().ToString("N");
        File.WriteAllText(temp, JsonSerializer.Serialize(_state, JsonOptions));
        File.Move(temp, _path, overwrite: true);
    }

    public OAuthClient? GetClient(string clientId)
    {
        lock (_lock) return _state.Clients.FirstOrDefault(c => c.ClientId == clientId);
    }

    public IReadOnlyList<OAuthClient> ListClients()
    {
        lock (_lock) return _state.Clients.OrderBy(c => c.ClientId).ToList();
    }

    public void SaveClient(OAuthClient client)
    {
        lock (_lock)
        {
            var index = _state.Clients.FindIndex(c => c.ClientId == client.ClientId);
            if (index >= 0) _state.Clients[index] = client;
            else _state.Clients.Add(client);
            Save();
        }
    }

    public bool DeleteClient(string clientId)
    {
        lock (_lock)
        {
            var removed = _state.Clients.RemoveAll(c => c.ClientId == clientId) > 0;
            if (removed) Save();
            return removed;
        }
    }

    public User? GetUser(string username)
    {
        lock (_lock) return _state.Users.FirstOrDefault(u => string.Equals(u.Username, username, StringComparison.OrdinalIgnoreCase));
    }

    public IReadOnlyList<User> ListUsers()
    {
        lock (_lock) return _state.Users.OrderBy(u => u.Username).ToList();
    }

    public void SaveUser(User user)
    {
        lock (_lock)
        {
            var index = _state.Users.FindIndex(u => string.Equals(u.Username, user.Username, StringComparison.OrdinalIgnoreCase));
            if (index >= 0) _state.Users[index] = user;
            else _state.Users.Add(user);
            Save();
        }
    }

    public bool DeleteUser(string username)
    {
        lock (_lock)
        {
            var removed = _state.Users.RemoveAll(u => string.Equals(u.Username, username, StringComparison.OrdinalIgnoreCase)) > 0;
            if (removed) Save();
            return removed;
        }
    }

    public void SaveCode(AuthorizationCode code)
    {
        lock (_lock)
        {
            _state.Codes.RemoveAll(c => c.Code == code.Code);
            _state.Codes.Add(code);
            Save();
        }
    }

    public AuthorizationCode? TakeCode(string code)
    {
        lock (_lock)
        {
            var found = _state.Codes.FirstOrDefault(c => c.Code == code);
            if (found is null) return null;
            _state.Codes.Remove(found);
            Save();
            return found;
        }
    }

    public void PurgeExpiredCodes(DateTimeOffset now)
    {
        lock (_lock)
        {
            if (_state.Codes.RemoveAll(c => c.ExpiresAt <= now) > 0) Save();
        }
    }

    public void SaveRefreshToken(RefreshToken token)
    {
        lock (_lock)
        {
            var index = _state.RefreshTokens.FindIndex(t => t.Token == token.Token);
            if (index >= 0) _state.RefreshTokens[index] = token;
            else _state.RefreshTokens.Add(token);
            Save();
        }
    }

    public RefreshToken? GetRefreshToken(string token)
    {
        lock (_lock) return _state.RefreshTokens.FirstOrDefault(t => t.Token == token);
    }

    public IReadOnlyList<RefreshToken> ListRefreshTokensForFamily(string familyId)
    {
        lock (_lock) return _state.RefreshTokens.Where(t => t.FamilyId == familyId).ToList();
    }

    public void RevokeRefreshTokenFamily(string familyId)
    {
        lock (_lock)
        {
            var changed = false;
            foreach (var token in _state.RefreshTokens.Where(t => t.FamilyId == familyId))
            {
                token.Revoked = true;
                changed = true;
            }

            if (changed) Save();
        }
    }

    public void RevokeRefreshToken(string token)
    {
        lock (_lock)
        {
            var found = _state.RefreshTokens.FirstOrDefault(t => t.Token == token);
            if (found is not null && !found.Revoked)
            {
                found.Revoked = true;
                Save();
            }
        }
    }

    public void RevokeAccessToken(string tokenId)
    {
        lock (_lock)
        {
            if (!_state.RevokedAccessTokens.Contains(tokenId))
            {
                _state.RevokedAccessTokens.Add(tokenId);
                Save();
            }
        }
    }

    public bool IsAccessTokenRevoked(string tokenId)
    {
        lock (_lock) return _state.RevokedAccessTokens.Contains(tokenId);
    }

    public string? GetSigningKeyPem()
    {
        lock (_lock) return _state.SigningKeyPem;
    }

    public void SaveSigningKeyPem(string pem)
    {
        lock (_lock)
        {
            _state.SigningKeyPem = pem;
            Save();
        }
    }
}
