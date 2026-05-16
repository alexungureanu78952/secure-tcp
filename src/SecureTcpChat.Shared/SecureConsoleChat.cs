using System.Net.Sockets;
using System.Security.Cryptography;

namespace SecureTcpChat.Shared;

public static class SecureConsoleChat
{
    public static async Task RunAsync(
        NetworkStream stream,
        SecureChatSession session,
        string localName,
        string remoteName,
        CancellationToken cancellationToken = default)
    {
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        var receiveTask = ReceiveLoopAsync(stream, session, remoteName, linkedCts);
        var sendTask = SendLoopAsync(stream, session, localName, linkedCts);

        var completedTask = await Task.WhenAny(receiveTask, sendTask);
        await linkedCts.CancelAsync();

        try
        {
            await completedTask;
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown after /exit or closed connection.
        }
    }

    private static async Task SendLoopAsync(
        NetworkStream stream,
        SecureChatSession session,
        string localName,
        CancellationTokenSource cancellationTokenSource)
    {
        Console.WriteLine();
        Console.WriteLine("Scrie un mesaj si apasa Enter. Comenzi: /tamper mesaj, /exit");

        while (!cancellationTokenSource.IsCancellationRequested)
        {
            var line = await Task.Run(Console.ReadLine, cancellationTokenSource.Token);

            if (line is null)
            {
                break;
            }

            if (string.Equals(line.Trim(), "/exit", StringComparison.OrdinalIgnoreCase))
            {
                await PacketTransport.SendAsync(stream, SecurePacket.ForExit(), cancellationTokenSource.Token);
                Console.WriteLine($"[{localName}] Conexiune inchisa.");
                break;
            }

            var tamper = line.StartsWith("/tamper ", StringComparison.OrdinalIgnoreCase);
            var message = tamper ? line["/tamper ".Length..] : line;

            if (string.IsNullOrWhiteSpace(message))
            {
                continue;
            }

            var packet = session.EncryptMessage(message);
            var packetToSend = tamper ? session.TamperCipherText(packet) : packet;

            if (tamper)
            {
                Console.WriteLine("[Tamper Activat] CipherText-ul a fost modificat dupa calcularea SHA-256.");
            }

            Console.WriteLine($"[Trimis Criptat] {SecureChatSession.RequiredCipherText(packetToSend)}");
            Console.WriteLine($"[Trimis SHA-256] {SecureChatSession.RequiredHash(packetToSend)}");

            await PacketTransport.SendAsync(stream, packetToSend, cancellationTokenSource.Token);
        }

        await cancellationTokenSource.CancelAsync();
    }

    private static async Task ReceiveLoopAsync(
        NetworkStream stream,
        SecureChatSession session,
        string remoteName,
        CancellationTokenSource cancellationTokenSource)
    {
        while (!cancellationTokenSource.IsCancellationRequested)
        {
            var packet = await PacketTransport.ReceiveAsync(stream, cancellationTokenSource.Token);

            if (packet is null)
            {
                Console.WriteLine($"[{remoteName}] Conexiunea a fost inchisa.");
                break;
            }

            if (string.Equals(packet.MessageType, PacketTypes.Exit, StringComparison.Ordinal))
            {
                Console.WriteLine($"[{remoteName}] A inchis chat-ul.");
                break;
            }

            try
            {
                Console.WriteLine($"[Primit Criptat] {SecureChatSession.RequiredCipherText(packet)}");
                var plainText = session.DecryptMessage(packet);
                Console.WriteLine($"[Primit Decriptat] {plainText}");
            }
            catch (IntegrityException exception)
            {
                Console.WriteLine($"[Eroare Integritate] {exception.Message}");
            }
            catch (Exception exception) when (exception is InvalidDataException or CryptographicException)
            {
                Console.WriteLine($"[Eroare Pachet] {exception.Message}");
            }
        }

        await cancellationTokenSource.CancelAsync();
    }
}
