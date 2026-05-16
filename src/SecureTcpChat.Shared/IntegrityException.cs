namespace SecureTcpChat.Shared;

public sealed class IntegrityException : Exception
{
    public IntegrityException(string message)
        : base(message)
    {
    }
}
