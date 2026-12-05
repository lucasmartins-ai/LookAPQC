using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.Tokens;

namespace Acme.Auth.Auth;

public class TokenService
{
    private readonly SecurityKey _signingKey;

    public TokenService(SecurityKey signingKey)
    {
        _signingKey = signingKey;
    }

    public void IssueCookie(HttpResponse response, string subject)
    {
        var credentials = new SigningCredentials(_signingKey, SecurityAlgorithms.RsaSha256);
        var token = new JwtSecurityToken(
            issuer: "acme",
            audience: "acme-api",
            claims: new[] { new Claim("sub", subject) },
            expires: DateTime.UtcNow.AddMinutes(15),
            signingCredentials: credentials);
        var jwt = new JwtSecurityTokenHandler().WriteToken(token);
        response.Cookies.Append("access_token", jwt, new CookieOptions { HttpOnly = true, Secure = true });
    }
}
