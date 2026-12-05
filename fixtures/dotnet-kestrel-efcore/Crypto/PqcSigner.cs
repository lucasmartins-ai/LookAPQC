using System.Security.Cryptography;

namespace Acme.Auth.Crypto;

public static class PqcSigner
{
    public static byte[] SignAuditRecord(byte[] record)
    {
        if (!MLDsa.IsSupported)
        {
            throw new PlatformNotSupportedException("ML-DSA needs OpenSSL 3.5 or newer");
        }

        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        return key.SignData(record);
    }
}
