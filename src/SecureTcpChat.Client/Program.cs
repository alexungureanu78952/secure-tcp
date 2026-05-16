using System.Net.Sockets;
using SecureTcpChat.Shared;

const string DefaultHost = "127.0.0.1";
const int DefaultPort = 8080;

var host = args.Length > 0 ? args[0] : DefaultHost;
var port = args.Length > 1 && int.TryParse(args[1], out var parsedPort)
    ? parsedPort
    : DefaultPort;

using var cancellationTokenSource = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    cancellationTokenSource.Cancel();
};

try
{
    using var client = new TcpClient();
    Console.WriteLine($"[Client] Conectare la {host}:{port}...");
    await client.ConnectAsync(host, port, cancellationTokenSource.Token);
    Console.WriteLine("[Client] Conectat la server.");

    await using var stream = client.GetStream();
    var secureSession = await DiffieHellmanHandshake.RunClientAsync(
        stream,
        Console.WriteLine,
        cancellationTokenSource.Token);

    Console.WriteLine("[Client] Handshake finalizat. Chat securizat activ.");

    await SecureConsoleChat.RunAsync(
        stream,
        secureSession,
        localName: "Client",
        remoteName: "Server",
        cancellationTokenSource.Token);

    return 0;
}
catch (OperationCanceledException)
{
    Console.WriteLine("[Client] Oprire solicitata.");
    return 0;
}
catch (Exception exception)
{
    Console.Error.WriteLine($"[Client Eroare] {exception.Message}");
    return 1;
}
