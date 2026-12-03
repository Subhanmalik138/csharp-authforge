using AuthForge.Server;

// The server binary is a thin wrapper: all behaviour lives in ServerHost
// (so tests can host the real app in-process) and AuthForge.Core.
return await ServerHost.RunAsync(args);
