using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using BasicJWTAuthenticator.Services;
using BasicJWTAuthenticator.Models;

namespace BasicJWTAuthenticator.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly IConfiguration _configuration;

        public AuthController(IConfiguration configuration)
        {
            _configuration = configuration;
        }

        [HttpPost("login")]
        public IActionResult Login([FromBody] LoginRequest request)
        {
            if (request is null || string.IsNullOrWhiteSpace(request.Username))
            {
                return BadRequest(new { message = "Username is required" });
            }

            var allowed = _configuration.GetSection("AllowedUsers").Get<List<string>>() ?? new List<string>();

            if (!allowed.Contains(request.Username, StringComparer.OrdinalIgnoreCase))
            {
                return Unauthorized(new { message = "User not authenticated" });
            }

            var token = TokenService.GenerateToken(request.Username, _configuration);
            return Ok(new { token });
        }

        [HttpGet("validate")]
        public IActionResult ValidateToken()
        {
            var authHeader = Request.Headers["Authorization"].ToString();
            if (string.IsNullOrWhiteSpace(authHeader))
            {
                return Unauthorized(new { message = "Missing Authorization header" });
            }

            const string bearerPrefix = "Bearer ";
            if (!authHeader.StartsWith(bearerPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return Unauthorized(new { message = "Invalid Authorization header" });
            }

            var token = authHeader.Substring(bearerPrefix.Length).Trim();
            if (string.IsNullOrEmpty(token))
            {
                return Unauthorized(new { message = "Bearer token missing" });
            }

            var principal = TokenService.ValidateToken(token, _configuration);
            if (principal is null || !principal.Identity?.IsAuthenticated == true)
            {
                return Unauthorized(new { message = "Token is invalid or expired" });
            }

            var username = principal.Identity?.Name
                ?? principal.FindFirst("unique_name")?.Value //ClaimTypes.Name
                ?? principal.FindFirst("name")?.Value;

            if (string.IsNullOrEmpty(username))
            {
                return Unauthorized(new { message = "Token does not contain username" });
            }

            return Ok(new
            {
                valid = true,
                username,
                message = "Token is valid"
            });
        }
    }
}