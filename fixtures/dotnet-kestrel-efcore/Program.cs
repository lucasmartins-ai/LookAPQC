using System.Security.Cryptography.X509Certificates;
using Acme.Auth.Auth;
using Acme.Auth.Tls;
using Microsoft.AspNetCore.Server.Kestrel.Https;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton<TokenService>();

var certificate = X509Certificate2.CreateFromPemFile("/run/certs/tls.crt", "/run/certs/tls.key");
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.ListenAnyIP(8443, listen =>
    {
        listen.UseHttps(new TlsHandshakeCallbackOptions
        {
            OnConnection = context => ValueTask.FromResult(TlsSetup.ServerOptions(certificate)),
        });
    });
});

var app = builder.Build();
app.MapPost("/login", (HttpResponse response, TokenService tokens, string subject) =>
{
    tokens.IssueCookie(response, subject);
    return Results.NoContent();
});
app.Run();
