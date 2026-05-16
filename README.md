# Secure TCP Chat

A Client-Server chat application over TCP, implemented in C#/.NET 8 for the "Secure Communications" assignment.

## Structure

- `src/SecureTcpChat.Shared` - packets, length-prefixed JSON transport, Diffie-Hellman, AES, and SHA-256.
- `src/SecureTcpChat.Server` - TCP server that listens for one client.
- `src/SecureTcpChat.Client` - TCP client that connects to the server.

## Running

```powershell
dotnet build SecureTcpChat.sln
dotnet run --project src/SecureTcpChat.Server
dotnet run --project src/SecureTcpChat.Client
```

The server uses port `8080` by default, and the client connects to `127.0.0.1:8080` by default.

Custom port:

```powershell
dotnet run --project src/SecureTcpChat.Server -- 9090
dotnet run --project src/SecureTcpChat.Client -- 127.0.0.1 9090
```

## Chat Commands

- normal message: encrypted with AES and sent inside a `SecurePacket`.
- `/tamper message`: encrypts the message, then intentionally modifies `CipherText` after calculating SHA-256.
- `/exit`: closes the chat.

## Console Output

- Diffie-Hellman public keys `A` and `B`.
- shared secret `S`, truncated for readability.
- AES-256 key derived as `SHA-256(S)`, truncated.
- `[Trimis Criptat]` and `[Trimis SHA-256]`.
- `[Primit Criptat]` and `[Primit Decriptat]`.
- `[Eroare Integritate]` when SHA-256 no longer matches `IV + CipherText`.

## Security Note

This implementation follows the assignment requirements: Diffie-Hellman for the shared secret, AES for confidentiality, and SHA-256 for integrity. In practice, unauthenticated Diffie-Hellman is vulnerable to Man-in-the-Middle attacks, and plain SHA-256 does not replace HMAC or digital signatures.
