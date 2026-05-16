using System.Security.Cryptography;
using System.Text;

namespace SecureTcpChat.Shared;

public sealed class SecureChatSession
{
    private readonly byte[] aesKey;

    public SecureChatSession(byte[] aesKey)
    {
        if (aesKey.Length != 32)
        {
            throw new ArgumentException("Cheia AES-256 trebuie sa aiba 32 bytes.", nameof(aesKey));
        }

        this.aesKey = aesKey.ToArray();
    }

    public SecurePacket EncryptMessage(string plainText)
    {
        var plainBytes = Encoding.UTF8.GetBytes(plainText);

        using var aes = Aes.Create();
        aes.KeySize = 256;
        aes.BlockSize = 128;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        aes.Key = aesKey;
        aes.GenerateIV();

        using var encryptor = aes.CreateEncryptor();
        var cipherText = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
        var hash = ComputeHash(aes.IV, cipherText);

        return new SecurePacket
        {
            MessageType = PacketTypes.Chat,
            Iv = Convert.ToBase64String(aes.IV),
            CipherText = Convert.ToBase64String(cipherText),
            Hash = Convert.ToBase64String(hash)
        };
    }

    public string DecryptMessage(SecurePacket packet)
    {
        if (!string.Equals(packet.MessageType, PacketTypes.Chat, StringComparison.Ordinal))
        {
            throw new InvalidDataException($"Pachetul primit nu este mesaj de chat: {packet.MessageType}.");
        }

        var iv = ReadBase64(packet.Iv, "IV");
        var cipherText = ReadBase64(packet.CipherText, "CipherText");
        var receivedHash = ReadBase64(packet.Hash, "Hash");
        var actualHash = ComputeHash(iv, cipherText);

        if (!CryptographicOperations.FixedTimeEquals(receivedHash, actualHash))
        {
            throw new IntegrityException("SHA-256 diferit. Pachetul a fost modificat sau corupt.");
        }

        using var aes = Aes.Create();
        aes.KeySize = 256;
        aes.BlockSize = 128;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        aes.Key = aesKey;
        aes.IV = iv;

        using var decryptor = aes.CreateDecryptor();
        var plainBytes = decryptor.TransformFinalBlock(cipherText, 0, cipherText.Length);

        return Encoding.UTF8.GetString(plainBytes);
    }

    public SecurePacket TamperCipherText(SecurePacket packet)
    {
        var cipherText = ReadBase64(packet.CipherText, "CipherText");

        if (cipherText.Length == 0)
        {
            throw new InvalidDataException("CipherText-ul nu poate fi corupt deoarece este gol.");
        }

        cipherText[0] ^= 0x01;

        return new SecurePacket
        {
            MessageType = packet.MessageType,
            Iv = packet.Iv,
            CipherText = Convert.ToBase64String(cipherText),
            Hash = packet.Hash
        };
    }

    public static string RequiredCipherText(SecurePacket packet)
    {
        return packet.CipherText ?? throw new InvalidDataException("Pachetul nu contine CipherText.");
    }

    public static string RequiredHash(SecurePacket packet)
    {
        return packet.Hash ?? throw new InvalidDataException("Pachetul nu contine Hash.");
    }

    private static byte[] ComputeHash(byte[] iv, byte[] cipherText)
    {
        var signedData = new byte[iv.Length + cipherText.Length];
        Buffer.BlockCopy(iv, 0, signedData, 0, iv.Length);
        Buffer.BlockCopy(cipherText, 0, signedData, iv.Length, cipherText.Length);

        return SHA256.HashData(signedData);
    }

    private static byte[] ReadBase64(string? value, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new InvalidDataException($"Pachetul nu contine campul {fieldName}.");
        }

        try
        {
            return Convert.FromBase64String(value);
        }
        catch (FormatException exception)
        {
            throw new InvalidDataException($"Campul {fieldName} nu este Base64 valid.", exception);
        }
    }
}
