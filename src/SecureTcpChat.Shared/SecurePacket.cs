namespace SecureTcpChat.Shared;

public sealed class SecurePacket
{
    public string MessageType { get; set; } = PacketTypes.Chat;

    public string? DhPublicKey { get; set; }

    public string? Iv { get; set; }

    public string? CipherText { get; set; }

    public string? Hash { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public static SecurePacket ForDhPublicKey(string publicKeyBase64)
    {
        return new SecurePacket
        {
            MessageType = PacketTypes.DhPublicKey,
            DhPublicKey = publicKeyBase64
        };
    }

    public static SecurePacket ForExit()
    {
        return new SecurePacket
        {
            MessageType = PacketTypes.Exit
        };
    }
}
