using System.Security.Cryptography;
using System.Text;
using NexusAuth.Shared.Email;
using Npgsql;
using NpgsqlTypes;

namespace NexusAuth.Persistence.Repositories;

public sealed class EmailVerificationCodeStore(NexusAuth.Persistence.DbContext dbContext)
    : IEmailVerificationCodeStore
{
    private const string HasValidChallengeSql = """
        SELECT EXISTS (
            SELECT 1
            FROM nexusauth.email_verification_challenges
            WHERE challenge_key = @challenge_key
              AND expires_at > @now
              AND failed_attempts < @max_attempts
        );
        """;

    private const string UpsertChallengeSql = """
        INSERT INTO nexusauth.email_verification_challenges (
            challenge_key,
            normalized_email,
            purpose,
            salt,
            code_hash,
            expires_at,
            failed_attempts,
            created_at
        )
        VALUES (
            @challenge_key,
            @normalized_email,
            @purpose,
            @salt,
            @code_hash,
            @expires_at,
            0,
            @created_at
        )
        ON CONFLICT (challenge_key) DO UPDATE
        SET normalized_email = EXCLUDED.normalized_email,
            purpose = EXCLUDED.purpose,
            salt = EXCLUDED.salt,
            code_hash = EXCLUDED.code_hash,
            expires_at = EXCLUDED.expires_at,
            failed_attempts = 0,
            created_at = EXCLUDED.created_at;
        """;

    private const string LockChallengeSql = """
        SELECT salt, code_hash, expires_at, failed_attempts
        FROM nexusauth.email_verification_challenges
        WHERE challenge_key = @challenge_key
        FOR UPDATE;
        """;

    private const string IncrementFailedAttemptsSql = """
        UPDATE nexusauth.email_verification_challenges
        SET failed_attempts = @failed_attempts
        WHERE challenge_key = @challenge_key;
        """;

    private const string DeleteChallengeSql = """
        DELETE FROM nexusauth.email_verification_challenges
        WHERE challenge_key = @challenge_key;
        """;

    private const string DeleteChallengeIfSaltMatchesSql = """
        DELETE FROM nexusauth.email_verification_challenges
        WHERE challenge_key = @challenge_key
          AND salt = @salt;
        """;

    public async Task<EmailVerificationSendReservation> TryReserveSendAsync(
        string normalizedEmail,
        string purpose,
        string challengeKey,
        string code,
        byte[] salt,
        DateTimeOffset now,
        TimeSpan lifetime,
        TimeSpan cooldown,
        int maxAttempts,
        CancellationToken cancellationToken = default)
    {
        ValidateReservationArguments(
            normalizedEmail,
            purpose,
            challengeKey,
            code,
            salt,
            lifetime,
            maxAttempts);

        var utcNow = now.ToUniversalTime();
        var expiresAt = utcNow.Add(lifetime);
        var codeHash = HashCode(salt, code);

        await using var connection = await OpenConnectionAsync(cancellationToken);
        await using var transaction =
            (NpgsqlTransaction)await connection.BeginTransactionAsync(cancellationToken);

        try
        {
            // All purposes and bindings share one mailbox budget. Lock before reading
            // either the budget or the challenge so a waiting transaction sees the commit.
            await using var gate = new NpgsqlCommand(
                "SELECT pg_advisory_xact_lock(hashtextextended(@email, 0))", connection, transaction);
            gate.Parameters.AddWithValue("email", normalizedEmail);
            await gate.ExecuteNonQueryAsync(cancellationToken);

            if (await HasValidChallengeAsync(
                    connection,
                    transaction,
                    challengeKey,
                    utcNow,
                    maxAttempts,
                    cancellationToken))
            {
                await transaction.CommitAsync(cancellationToken);
                return new EmailVerificationSendReservation(
                    EmailVerificationSendStatus.ExistingCode);
            }

            var budget = await CheckBudgetAsync(connection, transaction, normalizedEmail, utcNow,
                cooldown, failure: false, cancellationToken);
            if (budget is not null)
                return budget;

            await UpsertChallengeAsync(
                connection,
                transaction,
                challengeKey,
                normalizedEmail,
                purpose,
                salt,
                codeHash,
                expiresAt,
                utcNow,
                cancellationToken);

            await RecordEventAsync(connection, transaction, normalizedEmail, utcNow, false, cancellationToken);
            await transaction.CommitAsync(cancellationToken);
            return new EmailVerificationSendReservation(EmailVerificationSendStatus.Reserved);
        }
        catch
        {
            await RollbackAsync(transaction);
            throw;
        }
    }

    public async Task RemoveChallengeAsync(
        string challengeKey,
        byte[] salt,
        CancellationToken cancellationToken = default)
    {
        ValidateChallengeKey(challengeKey);
        ArgumentNullException.ThrowIfNull(salt);
        if (salt.Length == 0)
            throw new ArgumentException("Salt must not be empty.", nameof(salt));

        await using var connection = await OpenConnectionAsync(cancellationToken);
        await using var transaction =
            (NpgsqlTransaction)await connection.BeginTransactionAsync(cancellationToken);

        try
        {
            await DeleteChallengeIfSaltMatchesAsync(
                connection,
                transaction,
                challengeKey,
                salt,
                cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }
        catch
        {
            await RollbackAsync(transaction);
            throw;
        }
    }

    public async Task<bool> TryMatchAsync(
        string challengeKey,
        string code,
        DateTimeOffset now,
        int maxAttempts,
        bool consume,
        CancellationToken cancellationToken = default)
    {
        ValidateChallengeKey(challengeKey);
        ArgumentNullException.ThrowIfNull(code);
        if (maxAttempts <= 0)
            throw new ArgumentOutOfRangeException(nameof(maxAttempts), "Max attempts must be positive.");

        var utcNow = now.ToUniversalTime();

        await using var connection = await OpenConnectionAsync(cancellationToken);
        await using var transaction =
            (NpgsqlTransaction)await connection.BeginTransactionAsync(cancellationToken);

        try
        {
            await using var gate = new NpgsqlCommand("""
                SELECT normalized_email, pg_advisory_xact_lock(hashtextextended(normalized_email, 0))
                FROM nexusauth.email_verification_challenges WHERE challenge_key = @key
                """, connection, transaction);
            gate.Parameters.AddWithValue("key", challengeKey);
            if (await gate.ExecuteScalarAsync(cancellationToken) is not string email)
                return false;

            var challenge = await LockChallengeAsync(
                connection,
                transaction,
                challengeKey,
                cancellationToken);
            if (challenge is null)
            {
                await transaction.CommitAsync(cancellationToken);
                return false;
            }

            if (challenge.ExpiresAt <= utcNow || challenge.FailedAttempts >= maxAttempts)
            {
                await DeleteChallengeAsync(
                    connection,
                    transaction,
                    challengeKey,
                    cancellationToken);
                await transaction.CommitAsync(cancellationToken);
                return false;
            }

            if (await CheckBudgetAsync(connection, transaction, email, utcNow,
                    TimeSpan.Zero, failure: true, cancellationToken) is not null)
                return false;

            var candidateHash = HashCode(challenge.Salt, code);
            if (CryptographicOperations.FixedTimeEquals(candidateHash, challenge.CodeHash))
            {
                if (consume)
                {
                    await DeleteChallengeAsync(
                        connection,
                        transaction,
                        challengeKey,
                        cancellationToken);
                }

                await transaction.CommitAsync(cancellationToken);
                return true;
            }

            await RecordEventAsync(connection, transaction, email, utcNow, true, cancellationToken);
            var failedAttempts = challenge.FailedAttempts + 1;
            if (failedAttempts >= maxAttempts)
            {
                await DeleteChallengeAsync(
                    connection,
                    transaction,
                    challengeKey,
                    cancellationToken);
            }
            else
            {
                await IncrementFailedAttemptsAsync(
                    connection,
                    transaction,
                    challengeKey,
                    failedAttempts,
                    cancellationToken);
            }

            await transaction.CommitAsync(cancellationToken);
            return false;
        }
        catch
        {
            await RollbackAsync(transaction);
            throw;
        }
    }

    private async Task<NpgsqlConnection> OpenConnectionAsync(CancellationToken cancellationToken)
    {
        var connectionString = dbContext.Database.GetConnectionString()
            ?? dbContext.Database.GetDbConnection().ConnectionString;
        if (string.IsNullOrWhiteSpace(connectionString))
            throw new InvalidOperationException("Email verification storage requires a PostgreSQL connection string.");

        var connection = new NpgsqlConnection(connectionString);
        try
        {
            await connection.OpenAsync(cancellationToken);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    private static async Task<EmailVerificationSendReservation?> CheckBudgetAsync(
        NpgsqlConnection connection, NpgsqlTransaction transaction, string email,
        DateTimeOffset now, TimeSpan cooldown, bool failure, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            SELECT max(occurred_at), count(*) FILTER (WHERE occurred_at > @hour), count(*)
            FROM nexusauth.email_verification_events
            WHERE email_hash = @hash AND is_failure = @failure AND occurred_at > @day
            """, connection, transaction);
        command.Parameters.AddWithValue("hash", SHA256.HashData(Encoding.UTF8.GetBytes(email)));
        command.Parameters.AddWithValue("failure", failure);
        command.Parameters.AddWithValue("hour", now.AddHours(-1));
        command.Parameters.AddWithValue("day", now.AddDays(-1));
        await using var reader = await command.ExecuteReaderAsync(ct);
        await reader.ReadAsync(ct);
        if (!failure && !reader.IsDBNull(0))
        {
            var remaining = reader.GetFieldValue<DateTimeOffset>(0) + cooldown - now;
            if (remaining > TimeSpan.Zero)
                return new(EmailVerificationSendStatus.Cooldown, (int)Math.Ceiling(remaining.TotalSeconds));
        }
        if (reader.GetInt64(1) >= 10 || reader.GetInt64(2) >= 30)
            return new(EmailVerificationSendStatus.LimitReached);
        return null;
    }

    private static async Task RecordEventAsync(NpgsqlConnection connection, NpgsqlTransaction transaction,
        string email, DateTimeOffset now, bool failure, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            INSERT INTO nexusauth.email_verification_events (email_hash, is_failure, occurred_at)
            VALUES (@hash, @failure, @now)
            """, connection, transaction);
        command.Parameters.AddWithValue("hash", SHA256.HashData(Encoding.UTF8.GetBytes(email)));
        command.Parameters.AddWithValue("failure", failure);
        command.Parameters.AddWithValue("now", now);
        await command.ExecuteNonQueryAsync(ct);
    }

    private static async Task<bool> HasValidChallengeAsync(
        NpgsqlConnection connection,
        NpgsqlTransaction transaction,
        string challengeKey,
        DateTimeOffset now,
        int maxAttempts,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = HasValidChallengeSql;
        command.Parameters.Add(Parameter("challenge_key", NpgsqlDbType.Varchar, challengeKey));
        command.Parameters.Add(Parameter("now", NpgsqlDbType.TimestampTz, now));
        command.Parameters.Add(Parameter("max_attempts", NpgsqlDbType.Integer, maxAttempts));
        return (bool)(await command.ExecuteScalarAsync(cancellationToken)
            ?? throw new InvalidOperationException("PostgreSQL did not return a challenge existence result."));
    }

    private static async Task UpsertChallengeAsync(
        NpgsqlConnection connection,
        NpgsqlTransaction transaction,
        string challengeKey,
        string normalizedEmail,
        string purpose,
        byte[] salt,
        byte[] codeHash,
        DateTimeOffset expiresAt,
        DateTimeOffset createdAt,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = UpsertChallengeSql;
        command.Parameters.Add(Parameter("challenge_key", NpgsqlDbType.Varchar, challengeKey));
        command.Parameters.Add(Parameter("normalized_email", NpgsqlDbType.Varchar, normalizedEmail));
        command.Parameters.Add(Parameter("purpose", NpgsqlDbType.Varchar, purpose));
        command.Parameters.Add(Parameter("salt", NpgsqlDbType.Bytea, salt));
        command.Parameters.Add(Parameter("code_hash", NpgsqlDbType.Bytea, codeHash));
        command.Parameters.Add(Parameter("expires_at", NpgsqlDbType.TimestampTz, expiresAt));
        command.Parameters.Add(Parameter("created_at", NpgsqlDbType.TimestampTz, createdAt));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<ChallengeState?> LockChallengeAsync(
        NpgsqlConnection connection,
        NpgsqlTransaction transaction,
        string challengeKey,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = LockChallengeSql;
        command.Parameters.Add(Parameter("challenge_key", NpgsqlDbType.Varchar, challengeKey));

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
            return null;

        return new ChallengeState(
            reader.GetFieldValue<byte[]>(0),
            reader.GetFieldValue<byte[]>(1),
            ToUtcDateTime(reader.GetDateTime(2)),
            reader.GetInt32(3));
    }

    private static async Task IncrementFailedAttemptsAsync(
        NpgsqlConnection connection,
        NpgsqlTransaction transaction,
        string challengeKey,
        int failedAttempts,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = IncrementFailedAttemptsSql;
        command.Parameters.Add(Parameter("challenge_key", NpgsqlDbType.Varchar, challengeKey));
        command.Parameters.Add(Parameter("failed_attempts", NpgsqlDbType.Integer, failedAttempts));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task DeleteChallengeAsync(
        NpgsqlConnection connection,
        NpgsqlTransaction transaction,
        string challengeKey,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = DeleteChallengeSql;
        command.Parameters.Add(Parameter("challenge_key", NpgsqlDbType.Varchar, challengeKey));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task DeleteChallengeIfSaltMatchesAsync(
        NpgsqlConnection connection,
        NpgsqlTransaction transaction,
        string challengeKey,
        byte[] salt,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = DeleteChallengeIfSaltMatchesSql;
        command.Parameters.Add(Parameter("challenge_key", NpgsqlDbType.Varchar, challengeKey));
        command.Parameters.Add(Parameter("salt", NpgsqlDbType.Bytea, salt));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static NpgsqlParameter Parameter(string name, NpgsqlDbType type, object value) =>
        new(name, type)
        {
            Value = value
        };

    private static async Task RollbackAsync(NpgsqlTransaction transaction)
    {
        try
        {
            await transaction.RollbackAsync(CancellationToken.None);
        }
        catch
        {
            // Preserve the operation's original exception or cancellation.
        }
    }

    private static byte[] HashCode(byte[] salt, string code)
    {
        var codeBytes = Encoding.UTF8.GetBytes(code);
        var input = new byte[salt.Length + codeBytes.Length];
        salt.CopyTo(input, 0);
        codeBytes.CopyTo(input, salt.Length);
        return SHA256.HashData(input);
    }

    private static DateTime ToUtcDateTime(DateTime value) =>
        value.Kind switch
        {
            DateTimeKind.Utc => value,
            DateTimeKind.Local => value.ToUniversalTime(),
            _ => DateTime.SpecifyKind(value, DateTimeKind.Utc)
        };

    private static void ValidateReservationArguments(
        string normalizedEmail,
        string purpose,
        string challengeKey,
        string code,
        byte[] salt,
        TimeSpan lifetime,
        int maxAttempts)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedEmail);
        if (normalizedEmail.Length > 256)
            throw new ArgumentException("Normalized email is too long.", nameof(normalizedEmail));

        ArgumentException.ThrowIfNullOrWhiteSpace(purpose);
        if (purpose.Length > 64)
            throw new ArgumentException("Purpose is too long.", nameof(purpose));

        ValidateChallengeKey(challengeKey);

        ArgumentNullException.ThrowIfNull(code);
        ArgumentNullException.ThrowIfNull(salt);
        if (salt.Length == 0)
            throw new ArgumentException("Salt must not be empty.", nameof(salt));
        if (lifetime <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(lifetime), "Lifetime must be positive.");
        if (maxAttempts <= 0)
            throw new ArgumentOutOfRangeException(nameof(maxAttempts), "Max attempts must be positive.");
    }

    private static void ValidateChallengeKey(string challengeKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(challengeKey);
        if (challengeKey.Length > 128)
            throw new ArgumentException("Challenge key is too long.", nameof(challengeKey));
    }

    private sealed record ChallengeState(
        byte[] Salt,
        byte[] CodeHash,
        DateTime ExpiresAt,
        int FailedAttempts);
}
