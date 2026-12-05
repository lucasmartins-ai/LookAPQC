using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Acme.Auth.Tls;

public static class TlsSetup
{
    public static SslServerAuthenticationOptions ServerOptions(X509Certificate2 certificate) =>
        new SslServerAuthenticationOptions
        {
            ServerCertificate = certificate,
            EnabledSslProtocols = SslProtocols.Tls12,
        };
}
