using System.Numerics;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace SecureTcpChat.Shared;

public static class DiffieHellmanHandshake
{
    public static async Task<SecureChatSession> RunClientAsync(
        NetworkStream stream,
        Action<string> log,
        CancellationToken cancellationToken = default)
    {
        var local = DiffieHellmanSession.Create();

        await PacketTransport.SendAsync(stream, SecurePacket.ForDhPublicKey(local.PublicKeyBase64), cancellationToken);
        log($"[DH] Public client A: {DiffieHellmanSession.FormatShort(local.PublicKey)}");

        var serverPacket = await PacketTransport.ReceiveAsync(stream, cancellationToken)
            ?? throw new InvalidDataException("Serverul a inchis conexiunea in timpul handshake-ului DH.");

        var serverPublic = ReadDhPublicKey(serverPacket, "server");
        log($"[DH] Public server B: {DiffieHellmanSession.FormatShort(serverPublic)}");

        return CreateSession(local, serverPublic, log);
    }

    public static async Task<SecureChatSession> RunServerAsync(
        NetworkStream stream,
        Action<string> log,
        CancellationToken cancellationToken = default)
    {
        var clientPacket = await PacketTransport.ReceiveAsync(stream, cancellationToken)
            ?? throw new InvalidDataException("Clientul a inchis conexiunea in timpul handshake-ului DH.");

        var clientPublic = ReadDhPublicKey(clientPacket, "client");
        log($"[DH] Public client A: {DiffieHellmanSession.FormatShort(clientPublic)}");

        var local = DiffieHellmanSession.Create();
        await PacketTransport.SendAsync(stream, SecurePacket.ForDhPublicKey(local.PublicKeyBase64), cancellationToken);
        log($"[DH] Public server B: {DiffieHellmanSession.FormatShort(local.PublicKey)}");

        return CreateSession(local, clientPublic, log);
    }

    private static SecureChatSession CreateSession(
        DiffieHellmanSession local,
        BigInteger remotePublic,
        Action<string> log)
    {
        var sharedSecret = local.ComputeSharedSecret(remotePublic);
        var aesKey = SHA256.HashData(DiffieHellmanSession.ToUnsignedBigEndian(sharedSecret));

        log($"[DH] Secret comun S: {DiffieHellmanSession.FormatShort(sharedSecret)}");
        log($"[DH] Cheie AES-256 = SHA-256(S): {Convert.ToHexString(aesKey)[..32]}...");

        return new SecureChatSession(aesKey);
    }

    private static BigInteger ReadDhPublicKey(SecurePacket packet, string senderName)
    {
        if (!string.Equals(packet.MessageType, PacketTypes.DhPublicKey, StringComparison.Ordinal))
        {
            throw new InvalidDataException($"Se astepta cheia publica DH de la {senderName}, dar s-a primit '{packet.MessageType}'.");
        }

        if (string.IsNullOrWhiteSpace(packet.DhPublicKey))
        {
            throw new InvalidDataException($"Pachetul DH de la {senderName} nu contine cheia publica.");
        }

        return DiffieHellmanSession.PublicKeyFromBase64(packet.DhPublicKey);
    }
}
