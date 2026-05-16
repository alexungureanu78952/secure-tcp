using System.Net;
using System.Net.Sockets;
using SecureTcpChat.Shared;

const int DefaultPort = 8080;

var port = args.Length > 0 && int.TryParse(args[0], out var parsedPort)
    ? parsedPort
    : DefaultPort;

using var cancellationTokenSource = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    cancellationTokenSource.Cancel();
};

var listener = new TcpListener(IPAddress.Any, port);

try
{
    listener.Start();
    Console.WriteLine($"[Server] Asculta conexiuni TCP pe portul {port}.");
    Console.WriteLine("[Server] Porneste clientul intr-un alt terminal.");

    using var client = await listener.AcceptTcpClientAsync(cancellationTokenSource.Token);
    Console.WriteLine($"[Server] Client conectat: {client.Client.RemoteEndPoint}");

    await using var stream = client.GetStream();
    var secureSession = await DiffieHellmanHandshake.RunServerAsync(
        stream,
        Console.WriteLine,
        cancellationTokenSource.Token);

    Console.WriteLine("[Server] Handshake finalizat. Chat securizat activ.");

    await SecureConsoleChat.RunAsync(
        stream,
        secureSession,
        localName: "Server",
        remoteName: "Client",
        cancellationTokenSource.Token);

    return 0;
}
catch (OperationCanceledException)
{
    Console.WriteLine("[Server] Oprire solicitata.");
    return 0;
}
catch (Exception exception)
{
    Console.Error.WriteLine($"[Server Eroare] {exception.Message}");
    return 1;
}
finally
{
    listener.Stop();
}
