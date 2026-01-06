using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;

namespace BasicJWTAuthenticator.Services
{
    public static class TokenService
    {
        public static string GenerateToken(string username, IConfiguration configuration)
        {
            var jwt = configuration.GetSection("JwtSettings");
            var secretBase64 = jwt["SecretKey"] ?? throw new InvalidOperationException("JwtSettings:SecretKey required");
            var key = new SymmetricSecurityKey(Convert.FromBase64String(secretBase64));

            // Use signing only (no encryption) to simplify validation by JwtBearer middleware.
            var signingCredentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var claims = new[]
            {
                new Claim(ClaimTypes.Name, username)
            };

            var tokenHandler = new JwtSecurityTokenHandler();

            var tokenDescriptor = new SecurityTokenDescriptor
            {
                Subject = new ClaimsIdentity(claims),
                Expires = DateTime.UtcNow.AddMinutes(double.Parse(jwt["TokenLifetimeMinutes"] ?? "60")),
                Issuer = jwt["Issuer"],
                Audience = jwt["Audience"],
                SigningCredentials = signingCredentials
            };

            var token = tokenHandler.CreateToken(tokenDescriptor);
            return tokenHandler.WriteToken(token);
        }

        public static ClaimsPrincipal? ValidateToken(string token, IConfiguration configuration)
        {
            var jwt = configuration.GetSection("JwtSettings");
            var secretBase64 = jwt["SecretKey"] ?? throw new InvalidOperationException("JwtSettings:SecretKey required");
            var key = new SymmetricSecurityKey(Convert.FromBase64String(secretBase64));

            var parameters = new TokenValidationParameters
            {
                ValidIssuer = jwt["Issuer"],
                ValidAudience = jwt["Audience"],
                ValidateIssuer = false, //
                ValidateAudience = false, //
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = key,
                ClockSkew = TimeSpan.FromSeconds(30)
            };

            var handler = new JwtSecurityTokenHandler();
            try
            {
                var principal = handler.ValidateToken(token, parameters, out _);
                return principal;
            }
            catch
            {
                return null;
            }
        }
    }
}