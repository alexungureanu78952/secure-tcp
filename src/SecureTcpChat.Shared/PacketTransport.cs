using System.Buffers.Binary;
using System.Net.Sockets;
using System.Text.Json;

namespace SecureTcpChat.Shared;

public static class PacketTransport
{
    private const int MaxPacketSize = 1024 * 1024;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    public static async Task SendAsync(
        NetworkStream stream,
        SecurePacket packet,
        CancellationToken cancellationToken = default)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(packet, JsonOptions);

        if (json.Length > MaxPacketSize)
        {
            throw new InvalidDataException("Pachetul este prea mare pentru transport.");
        }

        var length = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(length, json.Length);

        await stream.WriteAsync(length, cancellationToken);
        await stream.WriteAsync(json, cancellationToken);
        await stream.FlushAsync(cancellationToken);
    }

    public static async Task<SecurePacket?> ReceiveAsync(
        NetworkStream stream,
        CancellationToken cancellationToken = default)
    {
        var lengthBuffer = new byte[4];

        if (!await ReadExactOrClosedAsync(stream, lengthBuffer, cancellationToken))
        {
            return null;
        }

        var length = BinaryPrimitives.ReadInt32BigEndian(lengthBuffer);

        if (length <= 0 || length > MaxPacketSize)
        {
            throw new InvalidDataException($"Dimensiune invalida pentru pachet: {length} bytes.");
        }

        var payload = new byte[length];

        if (!await ReadExactOrClosedAsync(stream, payload, cancellationToken))
        {
            return null;
        }

        return JsonSerializer.Deserialize<SecurePacket>(payload, JsonOptions)
            ?? throw new InvalidDataException("Pachetul JSON nu a putut fi deserializat.");
    }

    private static async Task<bool> ReadExactOrClosedAsync(
        NetworkStream stream,
        byte[] buffer,
        CancellationToken cancellationToken)
    {
        var totalRead = 0;

        while (totalRead < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(totalRead), cancellationToken);

            if (read == 0)
            {
                return false;
            }

            totalRead += read;
        }

        return true;
    }
}
