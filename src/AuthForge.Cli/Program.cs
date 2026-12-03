using System.Text;
using System.Text.Json;
using AuthForge.Core;
using AuthForge.Server;

/// <summary>
/// Admin CLI for AuthForge. Manages the same JSON state file the server uses,
/// so clients and users can be registered while the server is stopped.
/// The client secret is printed once at creation and never stored in cleartext.
/// </summary>
public static class Program
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            PrintUsage();
            return 0;
        }

        try
        {
            return args[0] switch
            {
                "serve" => await ServerHost.RunAsync(args[1..]),
                "client" => ClientCommand(args[1..]),
                "user" => UserCommand(args[1..]),
                "token" => await TokenCommand(args[1..]),
                "jwks" => await JwksCommand(args[1..]),
                "seed" => SeedCommand(args[1..]),
                _ => Unknown(args[0]),
            };
        }
        catch (CliException ex)
        {
            Console.Error.WriteLine($"error: {ex.Message}");
            return 2;
        }
    }

    // -- serve is delegated to ServerHost.RunAsync --------------------------------

    // -- clients -------------------------------------------------------------------

    private static int ClientCommand(string[] args)
    {
        if (args.Length == 0)
        {
            throw new CliException("client requires a subcommand: add, list, or remove.");
        }

        var store = OpenStore(args);
        return args[0] switch
        {
            "add" => ClientAdd(store, args[1..]),
            "list" => ClientList(store, args[1..]),
            "remove" => ClientRemove(store, args[1..]),
            _ => Unknown($"client {args[0]}"),
        };
    }

    private static int ClientAdd(IAuthStore store, string[] args)
    {
        var opts = new Args(args);
        var id = opts.Required("--id");
        var redirectUris = opts.All("--redirect-uri");
        var scopes = opts.All("--scope");
        var isPublic = opts.Flag("--public");
        var secret = opts.Value("--secret");

        if (redirectUris.Count == 0)
        {
            throw new CliException("client add requires at least one --redirect-uri.");
        }

        if (store.GetClient(id) is not null)
        {
            throw new CliException($"Client '{id}' already exists.");
        }

        foreach (var scope in scopes)
        {
            if (!ScopeRegistry.IsKnown(scope))
            {
                throw new CliException($"Unknown scope '{scope}'. Known scopes: {string.Join(", ", ScopeRegistry.KnownScopes.Keys)}.");
            }
        }

        if (isPublic && secret is not null)
        {
            throw new CliException("A public client (--public) cannot have a --secret.");
        }

        string? generatedSecret = null;
        string? secretHash = null;
        if (!isPublic)
        {
            generatedSecret = secret ?? TokenGenerator.NewToken(24);
            secretHash = PasswordHasher.Hash(generatedSecret);
        }

        store.SaveClient(new OAuthClient
        {
            ClientId = id,
            SecretHash = secretHash,
            RedirectUris = redirectUris,
            AllowedScopes = scopes,
        });

        Console.WriteLine($"Client '{id}' created ({(isPublic ? "public" : "confidential")}).");
        Console.WriteLine($"  redirect URIs: {string.Join(", ", redirectUris)}");
        Console.WriteLine($"  scopes: {(scopes.Count == 0 ? "(none)" : string.Join(' ', scopes))}");
        if (generatedSecret is not null)
        {
            Console.WriteLine("  client_secret (shown once, never stored in cleartext):");
            Console.WriteLine($"  {generatedSecret}");
        }

        return 0;
    }

    private static int ClientList(IAuthStore store, string[] args)
    {
        var opts = new Args(args);
        var clients = store.ListClients();
        if (opts.Flag("--json"))
        {
            Console.WriteLine(JsonSerializer.Serialize(clients.Select(c => new
            {
                c.ClientId,
                type = c.IsPublic ? "public" : "confidential",
                c.RedirectUris,
                c.AllowedScopes,
                c.CreatedAt,
            }), JsonOptions));
            return 0;
        }

        if (clients.Count == 0)
        {
            Console.WriteLine("No clients registered.");
            return 0;
        }

        foreach (var client in clients)
        {
            Console.WriteLine($"{client.ClientId} ({(client.IsPublic ? "public" : "confidential")}) — redirects: {string.Join(", ", client.RedirectUris)} — scopes: {string.Join(' ', client.AllowedScopes)}");
        }

        return 0;
    }

    private static int ClientRemove(IAuthStore store, string[] args)
    {
        var id = new Args(args).Required("--id");
        Console.WriteLine(store.DeleteClient(id) ? $"Client '{id}' removed." : $"Client '{id}' does not exist.");
        return 0;
    }

    // -- users ---------------------------------------------------------------------

    private static int UserCommand(string[] args)
    {
        if (args.Length == 0)
        {
            throw new CliException("user requires a subcommand: add, list, or remove.");
        }

        var store = OpenStore(args);
        return args[0] switch
        {
            "add" => UserAdd(store, args[1..]),
            "list" => UserList(store, args[1..]),
            "remove" => UserRemove(store, args[1..]),
            _ => Unknown($"user {args[0]}"),
        };
    }

    private static int UserAdd(IAuthStore store, string[] args)
    {
        var opts = new Args(args);
        var username = opts.Required("--username");
        var password = opts.Value("--password") ?? ReadPassword("Password: ");
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
        {
            throw new CliException("Username and password must not be empty.");
        }

        if (store.GetUser(username) is not null)
        {
            throw new CliException($"User '{username}' already exists.");
        }

        store.SaveUser(new User { Username = username, PasswordHash = PasswordHasher.Hash(password) });
        Console.WriteLine($"User '{username}' created.");
        return 0;
    }

    private static int UserList(IAuthStore store, string[] args)
    {
        var opts = new Args(args);
        var users = store.ListUsers();
        if (opts.Flag("--json"))
        {
            Console.WriteLine(JsonSerializer.Serialize(users.Select(u => new { u.Username, u.CreatedAt }), JsonOptions));
            return 0;
        }

        if (users.Count == 0)
        {
            Console.WriteLine("No users registered.");
            return 0;
        }

        foreach (var user in users)
        {
            Console.WriteLine($"{user.Username} (created {user.CreatedAt:yyyy-MM-dd})");
        }

        return 0;
    }

    private static int UserRemove(IAuthStore store, string[] args)
    {
        var username = new Args(args).Required("--username");
        Console.WriteLine(store.DeleteUser(username) ? $"User '{username}' removed." : $"User '{username}' does not exist.");
        return 0;
    }

    // -- token / jwks (against a running server) -------------------------------------

    private static async Task<int> TokenCommand(string[] args)
    {
        var opts = new Args(args);
        var url = opts.Required("--url").TrimEnd('/');
        var clientId = opts.Required("--client-id");
        var clientSecret = opts.Value("--client-secret");
        var scopes = opts.All("--scope");

        using var http = new HttpClient();
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["scope"] = string.Join(' ', scopes),
        };
        if (clientSecret is not null)
        {
            form["client_secret"] = clientSecret;
        }

        var response = await http.PostAsync(url + "/token", new FormUrlEncodedContent(form));
        var body = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode)
        {
            Console.Error.WriteLine($"Token request failed ({(int)response.StatusCode}): {body}");
            return 1;
        }

        Console.WriteLine(JsonSerializer.Serialize(JsonSerializer.Deserialize<JsonElement>(body), JsonOptions));
        return 0;
    }

    private static async Task<int> JwksCommand(string[] args)
    {
        var url = new Args(args).Required("--url").TrimEnd('/');
        using var http = new HttpClient();
        var body = await http.GetStringAsync(url + "/jwks");
        Console.WriteLine(JsonSerializer.Serialize(JsonSerializer.Deserialize<JsonElement>(body), JsonOptions));
        return 0;
    }

    // -- seed ------------------------------------------------------------------------

    private static int SeedCommand(string[] args)
    {
        var store = OpenStore(args);
        if (store.GetClient("demo-app") is null)
        {
            store.SaveClient(new OAuthClient
            {
                ClientId = "demo-app",
                RedirectUris = new List<string> { "http://localhost:8080/callback" },
                AllowedScopes = new List<string> { "openid", "profile", "read" },
            });
            Console.WriteLine("Created public demo client 'demo-app' (redirect http://localhost:8080/callback, scopes: openid profile read).");
        }

        if (store.GetClient("demo-service") is null)
        {
            const string secret = "demo-service-secret";
            store.SaveClient(new OAuthClient
            {
                ClientId = "demo-service",
                SecretHash = PasswordHasher.Hash(secret),
                RedirectUris = new List<string>(),
                AllowedScopes = new List<string> { "read", "write" },
            });
            Console.WriteLine("Created confidential demo client 'demo-service' with secret 'demo-service-secret' (scopes: read write).");
        }

        if (store.GetUser("alice") is null)
        {
            store.SaveUser(new User { Username = "alice", PasswordHash = PasswordHasher.Hash("wonderland") });
            Console.WriteLine("Created demo user 'alice' with password 'wonderland'.");
        }

        Console.WriteLine("Seed complete. Start the server with: authforge serve");
        return 0;
    }

    // -- helpers ---------------------------------------------------------------------

    private static IAuthStore OpenStore(string[] args)
    {
        var dataDir = new Args(args).Value("--data")
            ?? Environment.GetEnvironmentVariable("AUTHFORGE_DATA")
            ?? "authforge-data";
        return new JsonFileStore(dataDir);
    }

    private static string ReadPassword(string prompt)
    {
        Console.Write(prompt);
        var sb = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                break;
            }

            if (key.Key == ConsoleKey.Backspace && sb.Length > 0)
            {
                sb.Length--;
            }
            else if (!char.IsControl(key.KeyChar))
            {
                sb.Append(key.KeyChar);
            }
        }

        Console.WriteLine();
        return sb.ToString();
    }

    private static int Unknown(string command)
    {
        Console.Error.WriteLine($"Unknown command '{command}'. Run 'authforge --help' for usage.");
        return 2;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("""
            AuthForge — OAuth2 authorization server admin CLI.

            Usage: authforge <command> [options]

            Commands:
              serve [--port 5299] [--bind 127.0.0.1] [--data authforge-data]
                  Start the authorization server.
              client add --id <id> --redirect-uri <uri> [--redirect-uri <uri>...]
                         [--scope <scope>...] [--public | --secret <secret>]
                  Register a client. Without --public and without --secret a secret
                  is generated and printed once.
              client list [--json]
              client remove --id <id>
              user add --username <name> [--password <password>]
                  Register a user. Without --password you are prompted (no echo).
              user list [--json]
              user remove --username <name>
              token --url <issuer> --client-id <id> [--client-secret <secret>] [--scope ...]
                  Request a client-credentials token from a running server.
              jwks --url <issuer>
                  Print the server's public keys.
              seed [--data <dir>]
                  Create demo client 'demo-app', demo service 'demo-service',
                  and demo user 'alice' / 'wonderland'.

            All commands accept --data <dir> to select the state directory
            (default: authforge-data, or $AUTHFORGE_DATA).
            """);
    }

    /// <summary>Minimal option parser: --name value, --name value..., and --flag.</summary>
    private sealed class Args
    {
        private readonly string[] _args;

        public Args(string[] args) => _args = args;

        public string? Value(string name)
        {
            for (var i = 0; i + 1 < _args.Length; i++)
            {
                if (_args[i] == name)
                {
                    return _args[i + 1];
                }
            }

            return null;
        }

        public string Required(string name) =>
            Value(name) ?? throw new CliException($"Missing required option {name}.");

        public List<string> All(string name)
        {
            var values = new List<string>();
            for (var i = 0; i + 1 < _args.Length; i++)
            {
                if (_args[i] == name)
                {
                    values.Add(_args[i + 1]);
                }
            }

            return values;
        }

        public bool Flag(string name) => _args.Contains(name);
    }

    private sealed class CliException : Exception
    {
        public CliException(string message) : base(message)
        {
        }
    }
}
