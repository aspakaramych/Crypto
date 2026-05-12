using System.Security.Cryptography;

namespace Crypto;

public class CryptoCore : IDisposable
{
    private readonly ECDiffieHellman _dh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    public byte[] PublicKey => _dh.ExportSubjectPublicKeyInfo();
    public byte[] SessionKey { get; private set; }

    public void DeriveKey(byte[] otherPartyPublic)
    {
        using var otherDh = ECDiffieHellman.Create();
        otherDh.ImportSubjectPublicKeyInfo(otherPartyPublic, out _);
        SessionKey = _dh.DeriveKeyMaterial(otherDh.PublicKey);
    }

    public byte[] Encrypt(byte[] data)
    {
        using var aes = new AesGcm(SessionKey, 16);
        byte[] nonce = new byte[12], tag = new byte[16], cipher = new byte[data.Length];
        RandomNumberGenerator.Fill(nonce);
        aes.Encrypt(nonce, data, cipher, tag);
        return nonce.Concat(tag).Concat(cipher).ToArray();
    }

    public byte[] Decrypt(byte[] data)
    {
        using var aes = new AesGcm(SessionKey, 16);
        var nonce = data.Take(12).ToArray();
        var tag = data.Skip(12).Take(16).ToArray();
        var cipher = data.Skip(28).ToArray();
        var plain = new byte[cipher.Length];
        aes.Decrypt(nonce, cipher, tag, plain);
        return plain;
    }

    public void Dispose() => _dh.Dispose();
}