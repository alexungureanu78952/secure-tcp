using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;

namespace SecureTcpChat.Shared;

public sealed class DiffieHellmanSession
{
    private const string PrimeHex =
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
        "DE2BCBF6955817183995497CEA956AE515D2261898FA05101" +
        "5728E5A8AACAA68FFFFFFFFFFFFFFFF";

    private static readonly BigInteger PrimeValue = new(
        Convert.FromHexString(PrimeHex),
        isUnsigned: true,
        isBigEndian: true);

    private static readonly BigInteger GeneratorValue = new(2);

    private readonly BigInteger privateKey;

    private DiffieHellmanSession(BigInteger privateKey)
    {
        this.privateKey = privateKey;
        PublicKey = BigInteger.ModPow(GeneratorValue, privateKey, PrimeValue);
    }

    public BigInteger PublicKey { get; }

    public string PublicKeyBase64 => Convert.ToBase64String(ToUnsignedBigEndian(PublicKey));

    public static BigInteger Prime => PrimeValue;

    public static BigInteger Generator => GeneratorValue;

    public static DiffieHellmanSession Create()
    {
        Span<byte> bytes = stackalloc byte[32];
        BigInteger privateValue;

        do
        {
            RandomNumberGenerator.Fill(bytes);
            privateValue = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
        }
        while (privateValue < 2);

        return new DiffieHellmanSession(privateValue);
    }

    public BigInteger ComputeSharedSecret(BigInteger remotePublicKey)
    {
        if (remotePublicKey <= 1 || remotePublicKey >= PrimeValue - 1)
        {
            throw new InvalidDataException("Cheia publica DH primita nu este in intervalul valid.");
        }

        return BigInteger.ModPow(remotePublicKey, privateKey, PrimeValue);
    }

    public static BigInteger PublicKeyFromBase64(string publicKeyBase64)
    {
        var bytes = Convert.FromBase64String(publicKeyBase64);
        var value = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);

        if (value <= 1 || value >= PrimeValue - 1)
        {
            throw new InvalidDataException("Cheia publica DH primita nu este in intervalul valid.");
        }

        return value;
    }

    public static byte[] ToUnsignedBigEndian(BigInteger value)
    {
        return value.ToByteArray(isUnsigned: true, isBigEndian: true);
    }

    public static string FormatShort(BigInteger value)
    {
        var hex = value.ToString("X", CultureInfo.InvariantCulture);

        if (hex.Length <= 48)
        {
            return $"0x{hex}";
        }

        return $"0x{hex[..32]}...{hex[^16..]}";
    }
}
