namespace Demo.Bff.Options;

public class BffJwtOptions
{
    public string Issuer { get; set; } = default!;

    public string Audience { get; set; } = "demo-bff-api";

    public string[] ValidAlgorithms { get; set; } = [];
}
