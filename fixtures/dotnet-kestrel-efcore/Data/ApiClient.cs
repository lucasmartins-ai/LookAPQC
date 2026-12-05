using System.ComponentModel.DataAnnotations;

namespace Acme.Auth.Data;

public class ApiClient
{
    public int Id { get; set; }

    [MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(512)]
    public string PublicKey { get; set; } = string.Empty;
}
