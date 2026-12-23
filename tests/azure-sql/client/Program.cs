using Microsoft.Data.SqlClient;

// Usage: Client <connection string> <query>. ACCESS_TOKEN, if set, replaces the driver's sign-in.
try
{
    using var connection = new SqlConnection(args[0]);
    if (Environment.GetEnvironmentVariable("ACCESS_TOKEN") is { Length: > 0 } token)
    {
        connection.AccessToken = token;
    }
    await connection.OpenAsync();
    using var command = new SqlCommand(args[1], connection);
    using var reader = await command.ExecuteReaderAsync();
    do
    {
        while (await reader.ReadAsync())
        {
            var values = Enumerable.Range(0, reader.FieldCount)
                .Select(i => $"{reader.GetName(i)}={reader.GetValue(i)}");
            Console.WriteLine("ROW " + string.Join(" ", values));
        }
    } while (await reader.NextResultAsync());
    Console.WriteLine("OK");
    return 0;
}
catch (SqlException error)
{
    Console.WriteLine($"SQL ERROR {error.Number}: {error.Message.ReplaceLineEndings(" ")}");
    return 2;
}
