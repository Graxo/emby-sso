using System;
using System.Collections.Generic;
using System.Data;
using System.Globalization;
using System.IO;
using System.Linq;
using Emby.Sso.Licensing;
using Microsoft.Data.Sqlite;

namespace Emby.Sso.LicenceService.Storage
{
    /// <summary>
    /// Everything the service must not forget when the container restarts: which
    /// codes exist (as hashes), which servers each has been activated onto, and
    /// which PayPal events have already been acted on.
    ///
    /// WHY SQLITE, and not the JSONL files the vendor's offline tool uses:
    ///
    ///   * The activation cap is a security control, and enforcing it means
    ///     read-count-then-insert. That has to be one atomic step or two
    ///     simultaneous activations both read "2 used, 3 allowed" and both
    ///     insert. SQLite gives that with BEGIN IMMEDIATE and a UNIQUE index; a
    ///     flat file gives it only if this code hand-rolls locking, and
    ///     hand-rolled locking around a security cap is exactly the thing to not
    ///     hand-roll.
    ///   * A half-written append is a corrupt record. SQLite's journal makes a
    ///     crash mid-write a no-op instead.
    ///   * It is one file on the volume, backed up by copying it (with the
    ///     database quiesced, or `sqlite3 licences.db ".backup"`), and read by
    ///     the vendor with the sqlite3 CLI when a customer emails - which is the
    ///     other half of "did this person's activation reach me?".
    ///   * No second process, no port, nothing else to operate. The volume of a
    ///     one-person vendor selling a plugin does not need a database server and
    ///     would not be better served by one.
    ///
    /// The ledger stays a JSONL file beside it, in the offline tool's exact
    /// format, so `licencetool list` and `licencetool show` keep working on
    /// licences this service issued. The two are not redundant: the database is
    /// the authority and the thing transactions run against, the ledger is the
    /// compatibility view.
    /// </summary>
    public sealed class LicenceStore
    {
        private readonly string _connectionString;

        /// <summary>
        /// How many UTC days of check-in history are kept, today included. The
        /// portal shows at most 90; 400 is a year and a bit, so a "same month
        /// last year" comparison stays possible without the table growing for
        /// ever.
        /// </summary>
        public const int CheckinRetentionDays = 400;

        // The UTC day this store last pruned activation_checkins on. Pruning
        // is once per process per day, piggy-backed on the first check-in of
        // the day - see RecordCheckin.
        private string _checkinsPrunedOn;

        public LicenceStore(string databasePath)
            : this(databasePath, StoreAccess.CreateIfMissing)
        {
        }

        /// <summary>
        /// <paramref name="access"/> is how the management commands keep their
        /// promise not to invent a database. SQLite's default is to create the
        /// file, which is exactly wrong for `list-codes` against a mistyped
        /// LICENCE_DATA_DIR: the operator would get an empty table that reads as
        /// "no customers" and a stray licences.db in whatever directory they
        /// meant to look in. <see cref="StoreAccess.ReadOnly"/> also makes it
        /// impossible for a read command to write, rather than merely unlikely.
        /// </summary>
        public LicenceStore(string databasePath, StoreAccess access)
        {
            if (string.IsNullOrWhiteSpace(databasePath))
            {
                throw new ArgumentException("the store needs a path", nameof(databasePath));
            }

            Path = System.IO.Path.GetFullPath(databasePath);
            Access = access;

            _connectionString = new SqliteConnectionStringBuilder
            {
                DataSource = Path,
                Mode = access switch
                {
                    StoreAccess.ReadOnly => SqliteOpenMode.ReadOnly,
                    StoreAccess.ExistingOnly => SqliteOpenMode.ReadWrite,
                    _ => SqliteOpenMode.ReadWriteCreate,
                },

                // Every write path below takes the same IMMEDIATE transaction, so
                // writers queue rather than fail; five seconds is far more than a
                // queue of RSA signatures ever needs and still fails eventually
                // rather than hanging a request forever.
                DefaultTimeout = 5,
                Pooling = true,
                ForeignKeys = true,
            }.ToString();
        }

        public string Path { get; }

        public StoreAccess Access { get; }

        /// <summary>Whether there is a store at all. Asked before opening one, so that a
        /// missing file is reported as a missing file rather than as an empty database.</summary>
        public static bool Exists(string databasePath)
        {
            return !string.IsNullOrWhiteSpace(databasePath) && File.Exists(System.IO.Path.GetFullPath(databasePath));
        }

        /// <summary>
        /// Creates the schema if it is not there. Safe to call on every start;
        /// it is how an upgrade of an existing volume happens.
        /// </summary>
        public void Initialise()
        {
            var directory = System.IO.Path.GetDirectoryName(Path);

            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            SqliteConnection connection;

            try
            {
                connection = Open();
            }
            catch (SqliteException ex)
            {
                // SQLite says "unable to open database file" for every reason a
                // file cannot be opened, and the stack trace it comes with is
                // eight frames of ADO.NET that name none of them. In a container
                // the reason is almost always the same one: the mounted data
                // directory belongs to somebody else, and this process is not
                // root. SQLite needs to CREATE files here - the database, and
                // its -wal and -shm siblings - so being able to read the
                // directory is not enough.
                //
                // Say what was actually found, not what is usually wrong. The
                // previous version of this message told the operator to chown
                // the directory to 5678 - which is right, and is useless to
                // somebody who has already done exactly that and is looking at
                // the same error. It named no uid, so there was no way to tell
                // "you chowned the wrong directory" from "you chowned the right
                // one and something else is broken".
                //
                // So: the uid this process is really running as, whether the
                // directory is even there, and whether a plain file can be
                // created in it. Those three answers separate every cause this
                // failure has.
                throw new InvalidOperationException(
                    "The licence store at " + Path + " could not be opened: " + ex.Message + Environment.NewLine
                    + Environment.NewLine
                    + "  data directory : " + (directory ?? ".") + Environment.NewLine
                    + "  exists         : " + (Directory.Exists(directory) ? "yes" : "NO") + Environment.NewLine
                    + "  writable by me : " + (CanCreateAFileIn(directory) ? "yes" : "NO") + Environment.NewLine
                    + "  running as uid : " + EffectiveUid() + Environment.NewLine
                    + Environment.NewLine
                    + "SQLite has to CREATE files here - the database and its -wal and -shm siblings - so being "
                    + "able to READ the directory is not enough." + Environment.NewLine
                    + Environment.NewLine
                    + "If this is a bind mount, the HOST directory must be owned by the uid above, which is a "
                    + "different thing from the path inside the container:" + Environment.NewLine
                    + "    sudo chown -R " + EffectiveUid() + ":" + EffectiveUid() + " <the host directory>"
                    + Environment.NewLine + Environment.NewLine
                    + "Simpler: use a NAMED VOLUME instead. Docker gives a new named volume the ownership this "
                    + "image already set on /data, so it works with no chown and no root. See "
                    + "service/docs/first-run.md.",
                    ex);
            }

            using (connection)
            {

            // WAL is a property of the file, set once and persistent. A reader
            // (the health check, a support query) then never blocks the writer.
            Execute(connection, "PRAGMA journal_mode=WAL;");
            Execute(connection, "PRAGMA synchronous=FULL;");

            Execute(connection, @"
CREATE TABLE IF NOT EXISTS codes (
    id                   INTEGER PRIMARY KEY,
    code_hash            TEXT    NOT NULL UNIQUE,
    created_utc          TEXT    NOT NULL,
    status               TEXT    NOT NULL,
    licensee             TEXT    NOT NULL,
    activations_allowed  INTEGER NOT NULL,
    licence_days         INTEGER NOT NULL,
    expires_utc          TEXT,
    first_activated_utc  TEXT,
    source               TEXT    NOT NULL,
    paypal_event_id      TEXT,
    paypal_capture_id    TEXT,
    buyer_email          TEXT,
    origin_server_id     TEXT
);");

            // Columns added after a volume already exists. CREATE TABLE IF NOT
            // EXISTS does nothing to a table that is already there, so a new
            // column has to be added explicitly or an upgraded container fails on
            // the first sale rather than at startup.
            AddColumnIfMissing(connection, "codes", "origin_server_id", "TEXT");

            // When a code was voided and why. Written by both void paths - the
            // refund webhook and the `void-code` command - so that `show-code`
            // can answer "why does this customer's code not work?" with the
            // reason somebody actually gave, months later.
            AddColumnIfMissing(connection, "codes", "voided_utc", "TEXT");
            AddColumnIfMissing(connection, "codes", "void_reason", "TEXT");

            // A suspension is a hold the portal can lift again, kept apart
            // from the void columns so that a code that was suspended and
            // resumed does not read as one that was once refunded.
            AddColumnIfMissing(connection, "codes", "suspended_utc", "TEXT");
            AddColumnIfMissing(connection, "codes", "suspend_reason", "TEXT");

            // Codes a reseller system (the portal) manages through the vendor
            // API. vendor_ref is the reseller's own id for the sale; it is what
            // makes the vendor API idempotent, so it is unique where set and
            // NULL for every PayPal and manual code.
            AddColumnIfMissing(connection, "codes", "vendor_ref", "TEXT");
            Execute(connection, @"
CREATE UNIQUE INDEX IF NOT EXISTS ux_codes_vendor_ref
    ON codes (vendor_ref) WHERE vendor_ref IS NOT NULL;");

            // The second replay guard, and the one that survives PayPal sending
            // two different event ids for one payment: a capture can buy exactly
            // one code, enforced by the database rather than by a lookup that
            // could race.
            Execute(connection, @"
CREATE UNIQUE INDEX IF NOT EXISTS ux_codes_capture
    ON codes (paypal_capture_id) WHERE paypal_capture_id IS NOT NULL;");

            Execute(connection, @"
CREATE TABLE IF NOT EXISTS activations (
    id                INTEGER PRIMARY KEY,
    code_id           INTEGER NOT NULL REFERENCES codes(id),
    server_key        TEXT    NOT NULL,
    server_id         TEXT    NOT NULL,
    first_seen_utc    TEXT    NOT NULL,
    last_seen_utc     TEXT    NOT NULL,
    issue_count       INTEGER NOT NULL,
    plugin_version    TEXT,
    last_fingerprint  TEXT,
    UNIQUE (code_id, server_key)
);");

            // WHAT A LICENCE IS WAITING FOR. This service cannot sign: the
            // private key that mints licences is not on this host and is not
            // reachable from it, because a key that signs for every customer
            // has no business sitting behind a port on the internet. So an
            // activation records what has to be signed, and a person with the
            // key signs it elsewhere and uploads the result.
            //
            // One row per activation, created when the activation is first
            // allowed and never afterwards: the licensee, server id, issue date
            // and expiry are decided HERE, once, and the signing machine is only
            // asked to sign exactly them. That is what stops an operator - or
            // anyone who reaches the admin page - from quietly signing a longer
            // licence or one for a different server than was paid for; the
            // upload is checked against this row and refused if it disagrees.
            Execute(connection, @"
CREATE TABLE IF NOT EXISTS signing_requests (
    id             INTEGER PRIMARY KEY,
    request_id     TEXT    NOT NULL UNIQUE,
    activation_id  INTEGER NOT NULL UNIQUE REFERENCES activations(id),
    code_id        INTEGER NOT NULL REFERENCES codes(id),
    licensee       TEXT    NOT NULL,
    server_id      TEXT    NOT NULL,
    issued_at_utc  TEXT    NOT NULL,
    expires_utc    TEXT    NOT NULL,
    requested_utc  TEXT    NOT NULL,
    licence        TEXT,
    key_id         TEXT,
    fingerprint    TEXT,
    signed_utc     TEXT
);");

            // A released activation no longer holds a seat. The row stays rather
            // than being deleted: the signing request hangs off it, and the
            // status endpoint answers "revoked" for the licence it carried.
            AddColumnIfMissing(connection, "activations", "released_utc", "TEXT");

            // Licences the daily status check handed back because the code's
            // expiry had moved past the one the server held (a vendor renewal,
            // or an expiry an operator extended). signing_requests cannot hold
            // these: it is one row per activation whose terms are fixed at
            // first activation, and that row is what an upload is checked
            // against. So every renewed licence gets a row here, and EVERY
            // fingerprint ever handed out stays recognisable - the status check
            // must still know the old licence (a server that failed to save the
            // new one asks with it again tomorrow) and must still be able to
            // revoke each one. The licence itself is not stored, for the reason
            // LicenceFormat.Fingerprint gives; its expiry is, because that is
            // what the next status check compares against.
            Execute(connection, @"
CREATE TABLE IF NOT EXISTS renewed_licences (
    fingerprint    TEXT    PRIMARY KEY,
    activation_id  INTEGER NOT NULL REFERENCES activations(id),
    code_id        INTEGER NOT NULL REFERENCES codes(id),
    key_id         TEXT    NOT NULL,
    issued_at_utc  TEXT    NOT NULL,
    expires_utc    TEXT    NOT NULL
);");

            // How often each activation checked in, one row per activation per
            // UTC day, so the portal can draw "check-ins over time" per server.
            // A counter per day rather than a row per request: a plugin asks
            // once a day, but a restart loop or a retrying proxy asks hundreds
            // of times, and a table that grows with every request is a table
            // somebody's broken server can fill the volume with. This one grows
            // by at most one row per server per day whatever the server does,
            // and is cut back to CheckinRetentionDays (see RecordCheckin).
            //
            // Written only by a check-in that was answered for an activation -
            // a successful /v1/activate, a status check whose fingerprint this
            // store issued - so a refused or unknown request leaves no trace
            // here, the same as it leaves none in activations.
            Execute(connection, @"
CREATE TABLE IF NOT EXISTS activation_checkins (
    activation_id  INTEGER NOT NULL REFERENCES activations(id),
    day            TEXT    NOT NULL,
    checks         INTEGER NOT NULL,
    PRIMARY KEY (activation_id, day)
);");

            // The pruning DELETE is by day alone; without this it is a scan of
            // the whole table, once a day, inside a write transaction.
            Execute(connection, @"
CREATE INDEX IF NOT EXISTS ix_activation_checkins_day
    ON activation_checkins (day);");

            Execute(connection, @"
CREATE INDEX IF NOT EXISTS ix_signing_requests_waiting
    ON signing_requests (requested_utc) WHERE signed_utc IS NULL;");

            Execute(connection, @"
CREATE TABLE IF NOT EXISTS webhook_events (
    event_id         TEXT PRIMARY KEY,
    transmission_id  TEXT,
    event_type       TEXT,
    received_utc     TEXT NOT NULL,
    outcome          TEXT NOT NULL,
    code_id          INTEGER
);");
            }
        }

        /// <summary>
        /// Writes a consistent copy of the whole database to
        /// <paramref name="path"/>, which must not exist.
        ///
        /// VACUUM INTO rather than File.Copy. This database runs in WAL mode, so
        /// at any instant the .db file alone is an old snapshot and the committed
        /// truth is spread across it and the -wal beside it. Copying just the .db
        /// silently loses recent activations; copying all three while a write is
        /// in flight can produce a set that do not agree. VACUUM INTO takes a
        /// read transaction and writes one self-contained, already-checkpointed
        /// file - which is the only cheap way to get a backup that is certain to
        /// open.
        /// </summary>
        public void SnapshotTo(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                throw new ArgumentException("a snapshot needs a destination", nameof(path));
            }

            var full = System.IO.Path.GetFullPath(path);

            if (File.Exists(full))
            {
                // VACUUM INTO refuses an existing file, and so does this, with a
                // sentence instead of a SQLite error code.
                throw new InvalidOperationException("There is already a file at " + full + ". A snapshot never overwrites.");
            }

            using var connection = Open();
            using var command = connection.CreateCommand();

            // Parameterised: the path is ours, but VACUUM INTO takes an
            // expression and building SQL by concatenating a file path is a
            // habit worth not having.
            command.CommandText = "VACUUM INTO $path;";
            command.Parameters.AddWithValue("$path", full);
            command.ExecuteNonQuery();
        }

        /// <summary>
        /// The uid this process is really running as, so a startup failure can
        /// print it. .NET exposes no portable way to ask, and the image is
        /// Linux-only, so /proc/self/status it is - its `Uid:` line is real,
        /// effective, saved, filesystem, and the effective one is what the
        /// kernel checks a write against.
        /// </summary>
        private static string EffectiveUid()
        {
            try
            {
                foreach (var line in File.ReadAllLines("/proc/self/status"))
                {
                    if (!line.StartsWith("Uid:", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    var fields = line.Split(new[] { '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries);

                    if (fields.Length >= 3)
                    {
                        return fields[2];
                    }
                }
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                // Not Linux, or a stripped /proc. The message is worth slightly
                // less; it is not worth failing differently over.
            }

            return "unknown";
        }

        /// <summary>
        /// Whether this process can actually create a file here - which is the
        /// question, and is not the same as whether it can read the directory.
        /// The probe is removed again whatever happens.
        /// </summary>
        private static bool CanCreateAFileIn(string directory)
        {
            if (string.IsNullOrEmpty(directory) || !Directory.Exists(directory))
            {
                return false;
            }

            var probe = System.IO.Path.Combine(directory, ".write-probe-" + Guid.NewGuid().ToString("N"));

            try
            {
                using (File.Create(probe))
                {
                }

                return true;
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                return false;
            }
            finally
            {
                try
                {
                    File.Delete(probe);
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    // It was never created, or cannot be removed. Either way this
                    // is a diagnostic on a failing path; do not mask the real
                    // error with a cleanup one.
                }
            }
        }

        /// <summary>Cheap proof that the volume is mounted and writable, for /healthz.</summary>
        public void CheckWritable()
        {
            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);

            Execute(connection, transaction, "CREATE TABLE IF NOT EXISTS health_probe (checked_utc TEXT NOT NULL);");
            Execute(connection, transaction, "DELETE FROM health_probe;");

            using (var insert = connection.CreateCommand())
            {
                insert.Transaction = transaction;
                insert.CommandText = "INSERT INTO health_probe (checked_utc) VALUES ($t);";
                insert.Parameters.AddWithValue("$t", LicenceFormat.Iso(DateTimeOffset.UtcNow));
                insert.ExecuteNonQuery();
            }

            transaction.Commit();
        }

        /// <summary>
        /// The whole activation decision, in one transaction.
        ///
        /// THIS METHOD IS THE ACTIVATION CAP. Everything about it is arranged so
        /// that the count and the insert cannot be separated: BEGIN IMMEDIATE
        /// takes the write lock before the count is read, so a second request
        /// waits rather than reading a stale count, and UNIQUE (code_id,
        /// server_key) is the backstop if that reasoning is ever wrong.
        ///
        /// IT NO LONGER MINTS ANYTHING. It used to be handed a signing function
        /// and call it inside the transaction, which was atomic and neat and
        /// required the private key to be on this host. It is not any more. What
        /// happens instead is that the terms of the licence - who, which server,
        /// from when, until when - are decided here, once, written to
        /// signing_requests, and never changed. A person with the key signs
        /// exactly those terms elsewhere and uploads the result, which is checked
        /// back against this row.
        ///
        /// The consequence is visible to the customer and is not hidden: the
        /// first activation of a code returns AwaitingSignature, not a licence.
        /// A repeat activation of a server whose licence has since been signed
        /// returns it immediately. That is the price of the key not being here,
        /// and it is the right price.
        /// </summary>
        /// <param name="newRequestId">
        /// Makes the opaque id the exchange file is matched on. Passed in rather
        /// than generated here so the randomness has one source and the tests can
        /// be deterministic.
        /// </param>
        public ActivationOutcome Activate(
            string codeHash,
            string serverId,
            string serverKey,
            string pluginVersion,
            DateTimeOffset now,
            Func<string> newRequestId)
        {
            if (newRequestId == null)
            {
                throw new ArgumentNullException(nameof(newRequestId));
            }

            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);

            var code = ReadCode(connection, transaction, codeHash);

            if (code == null)
            {
                return ActivationOutcome.Unknown(ActivationStatus.UnknownCode);
            }

            if (!string.Equals(code.Status, CodeStatus.Active, StringComparison.Ordinal))
            {
                // Suspended is said out loud: the customer holding the code is
                // the one who can settle whatever the hold is about, and
                // "not recognised" would send them hunting for a typo.
                if (string.Equals(code.Status, CodeStatus.Suspended, StringComparison.Ordinal))
                {
                    return ActivationOutcome.Unknown(ActivationStatus.Suspended);
                }

                // Unpaid, or voided by a refund. The contract folds both into
                // invalid_code, deliberately: the caller holding the code learns
                // only that it is not usable, not the state of the vendor's
                // PayPal account.
                return ActivationOutcome.Unknown(
                    string.Equals(code.Status, CodeStatus.Unpaid, StringComparison.Ordinal)
                        ? ActivationStatus.NotPaid
                        : ActivationStatus.Void);
            }

            // A code that has run out is refused before anything is written:
            // no seat, no signing request, no licence that is dead on arrival.
            // Without this a new server took a seat for a licence the plugin
            // refuses as expired. Paying again moves expires_utc on, and the
            // next attempt goes through.
            if (code.ExpiresUtc != null && code.ExpiresUtc.Value <= now)
            {
                return ActivationOutcome.Unknown(ActivationStatus.Expired);
            }

            var used = CountActivations(connection, transaction, code.Id);
            var existing = ReadActivation(connection, transaction, code.Id, serverKey);
            var reopening = existing != null && IsReleased(connection, transaction, existing.Value);

            // The expiry is fixed at the code's first activation and every
            // signing request made from it carries the same one, so the second
            // server a customer activates does not get a longer licence than the
            // first. Only moving the code's expiry (a vendor renewal, an
            // operator's extension) lengthens a licence, and then through
            // renewed_licences, never by changing a signing request: see
            // ActivationService.UpToDate and LicenceStatusService.
            //
            // A vendor-managed code always has expires_utc set (the vendor's
            // paid-until), so for those this never falls through to
            // now + licence_days: the licence runs to what was sold.
            var expires = code.ExpiresUtc ?? now.AddDays(code.LicenceDays);

            // A released activation holds no seat, so taking it back needs a free
            // one exactly like a new server does. Without this, release-then-
            // reactivate would be a way to exceed the seat count.
            if ((existing == null || reopening) && used >= code.ActivationsAllowed)
            {
                return ActivationOutcome.Refused(ActivationStatus.Exhausted, used, code.ActivationsAllowed, expires);
            }

            if (code.ExpiresUtc == null)
            {
                Update(
                    connection,
                    transaction,
                    "UPDATE codes SET expires_utc = $e, first_activated_utc = $f WHERE id = $id;",
                    ("$e", LicenceFormat.Iso(expires)),
                    ("$f", LicenceFormat.Iso(now)),
                    ("$id", code.Id));
            }

            long activationId;
            var first = existing == null;

            if (first)
            {
                Update(
                    connection,
                    transaction,
                    @"INSERT INTO activations
                        (code_id, server_key, server_id, first_seen_utc, last_seen_utc, issue_count, plugin_version, last_fingerprint)
                      VALUES ($c, $k, $s, $t, $t, 1, $v, NULL);",
                    ("$c", code.Id),
                    ("$k", serverKey),
                    ("$s", serverId),
                    ("$t", LicenceFormat.Iso(now)),
                    ("$v", (object)pluginVersion ?? DBNull.Value));

                activationId = ReadActivation(connection, transaction, code.Id, serverKey).Value;
                used++;
            }
            else
            {
                activationId = existing.Value;

                if (reopening)
                {
                    used++;
                }

                Update(
                    connection,
                    transaction,
                    @"UPDATE activations
                         SET last_seen_utc = $t, issue_count = issue_count + 1, plugin_version = $v,
                             released_utc = NULL
                       WHERE id = $id;",
                    ("$t", LicenceFormat.Iso(now)),
                    ("$v", (object)pluginVersion ?? DBNull.Value),
                    ("$id", activationId));
            }

            // A check-in, in the same transaction as last_seen_utc: either both
            // are written or, if anything below throws, neither is. Every
            // return above this line is a refusal and records nothing.
            RecordCheckin(connection, transaction, activationId, now);

            // One request per activation, created once. A second activation of
            // the same server does NOT create a second request: it is the same
            // licence, and asking for it to be signed twice would put two live
            // credentials for one server into circulation.
            var request = ReadSigningRequest(connection, transaction, activationId);

            if (request == null)
            {
                var requestId = newRequestId();

                Update(
                    connection,
                    transaction,
                    @"INSERT INTO signing_requests
                        (request_id, activation_id, code_id, licensee, server_id, issued_at_utc, expires_utc, requested_utc)
                      VALUES ($r, $a, $c, $l, $s, $i, $e, $i);",
                    ("$r", requestId),
                    ("$a", activationId),
                    ("$c", code.Id),
                    ("$l", LicenseeFor(codeHash)),
                    ("$s", serverId),
                    ("$i", LicenceFormat.Iso(now)),
                    ("$e", LicenceFormat.Iso(expires)));

                request = ReadSigningRequest(connection, transaction, activationId);
            }

            transaction.Commit();

            if (request.Licence == null)
            {
                return ActivationOutcome.Waiting(request, used, code.ActivationsAllowed, expires, first);
            }

            return ActivationOutcome.Issued(
                first ? ActivationStatus.NewActivation : ActivationStatus.AlreadyActivated,
                request,
                used,
                code.ActivationsAllowed,
                expires);
        }

        /// <summary>
        /// What goes in a licence's `sub` claim.
        ///
        /// The buyer's email is in this store and is NOT used. `sub` ends up in a
        /// token that sits in a config file on somebody else's server, gets
        /// pasted into support threads, and is readable by anyone who can decode
        /// base64 - which is everyone. The code tag identifies the customer to
        /// the vendor, against this store and the outbox, without putting a
        /// customer's email address in a string that travels. It is also written
        /// into the exchange file that goes to the signing machine, which is a
        /// second reason for it to say as little as it can.
        /// </summary>
        public static string LicenseeFor(string codeHash)
        {
            return "code:" + RedemptionCode.LogTag(codeHash);
        }

        /// <summary>
        /// Everything waiting to be signed, oldest first, for the file the admin
        /// page hands the operator.
        /// </summary>
        public IReadOnlyList<SigningRequestRow> WaitingToBeSigned(int limit)
        {
            using var connection = Open();

            using var command = connection.CreateCommand();

            command.CommandText = @"
SELECT request_id, activation_id, licensee, server_id, issued_at_utc, expires_utc, requested_utc
  FROM signing_requests
 WHERE signed_utc IS NULL
 ORDER BY requested_utc, id
 LIMIT $limit;";
            command.Parameters.AddWithValue("$limit", limit);

            var rows = new List<SigningRequestRow>();

            using var reader = command.ExecuteReader();

            while (reader.Read())
            {
                rows.Add(new SigningRequestRow(
                    reader.GetString(0),
                    reader.GetInt64(1),
                    reader.GetString(2),
                    reader.GetString(3),
                    reader.GetString(4),
                    reader.GetString(5),
                    reader.GetString(6),
                    null,
                    null,
                    null,
                    null));
            }

            return rows;
        }

        /// <summary>
        /// The state of the code a licence was signed from, found by that
        /// licence's fingerprint.
        ///
        /// The fingerprint is a SHA-256 of the licence string, which is what
        /// this store already records for every signed request - so a plugin can
        /// ask about its licence without sending the licence itself, and this
        /// service can answer without ever holding one it did not issue.
        ///
        /// Null when no signed request carries that fingerprint. That is the
        /// honest answer for a restored backup or a rebuilt store as well as for
        /// a licence this deployment never made, and the caller treats it as
        /// "do not act" rather than "revoke" for exactly that reason.
        /// </summary>
        public CodeSummary FindCodeByLicenceFingerprint(string fingerprint)
        {
            if (string.IsNullOrWhiteSpace(fingerprint))
            {
                return null;
            }

            using var connection = Open();

            long codeId;

            using (var command = connection.CreateCommand())
            {
                command.CommandText = @"
SELECT code_id FROM signing_requests WHERE fingerprint = $f
UNION ALL
SELECT code_id FROM renewed_licences WHERE fingerprint = $f
LIMIT 1;";
                command.Parameters.AddWithValue("$f", fingerprint);

                var found = command.ExecuteScalar();

                if (found == null || found == DBNull.Value)
                {
                    return null;
                }

                codeId = Convert.ToInt64(found, CultureInfo.InvariantCulture);
            }

            foreach (var summary in ListCodes())
            {
                if (summary.Id == codeId)
                {
                    return summary;
                }
            }

            return null;
        }

        public int CountWaitingToBeSigned()
        {
            using var connection = Open();
            using var command = connection.CreateCommand();

            command.CommandText = "SELECT COUNT(*) FROM signing_requests WHERE signed_utc IS NULL;";

            return Convert.ToInt32(command.ExecuteScalar(), CultureInfo.InvariantCulture);
        }

        /// <summary>The one row an upload claims to answer, or null if there is no such request.</summary>
        public SigningRequestRow FindSigningRequest(string requestId)
        {
            using var connection = Open();

            return ReadSigningRequestById(connection, null, requestId);
        }

        /// <summary>
        /// Stores a signed licence against the request it answers.
        ///
        /// Refuses a request that is already signed rather than overwriting it.
        /// A customer's licence is a live credential that has already been
        /// handed out; replacing it would silently invalidate the one they are
        /// using, and doing that by re-uploading yesterday's file by mistake is
        /// far too easy. Reissuing is a deliberate act - see the admin page.
        /// </summary>
        public StoreSignedResult StoreSignedLicence(
            string requestId,
            string licence,
            string keyId,
            string fingerprint,
            DateTimeOffset now)
        {
            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);

            var row = ReadSigningRequestById(connection, transaction, requestId);

            if (row == null)
            {
                return StoreSignedResult.NoSuchRequest;
            }

            if (row.Licence != null)
            {
                return string.Equals(row.Licence, licence, StringComparison.Ordinal)
                    ? StoreSignedResult.AlreadyTheSame
                    : StoreSignedResult.AlreadySigned;
            }

            Update(
                connection,
                transaction,
                @"UPDATE signing_requests
                     SET licence = $l, key_id = $k, fingerprint = $f, signed_utc = $t
                   WHERE request_id = $r AND signed_utc IS NULL;",
                ("$l", licence),
                ("$k", keyId),
                ("$f", fingerprint),
                ("$t", LicenceFormat.Iso(now)),
                ("$r", requestId));

            Update(
                connection,
                transaction,
                "UPDATE activations SET last_fingerprint = $f WHERE id = $id;",
                ("$f", fingerprint),
                ("$id", row.ActivationId));

            transaction.Commit();

            return StoreSignedResult.Stored;
        }

        private static SigningRequestRow ReadSigningRequest(SqliteConnection connection, SqliteTransaction transaction, long activationId)
        {
            using var command = connection.CreateCommand();

            command.Transaction = transaction;
            command.CommandText = @"
SELECT request_id, activation_id, licensee, server_id, issued_at_utc, expires_utc, requested_utc,
       licence, key_id, fingerprint, signed_utc
  FROM signing_requests WHERE activation_id = $a;";
            command.Parameters.AddWithValue("$a", activationId);

            return ReadOneSigningRequest(command);
        }

        private static SigningRequestRow ReadSigningRequestById(SqliteConnection connection, SqliteTransaction transaction, string requestId)
        {
            using var command = connection.CreateCommand();

            command.Transaction = transaction;
            command.CommandText = @"
SELECT request_id, activation_id, licensee, server_id, issued_at_utc, expires_utc, requested_utc,
       licence, key_id, fingerprint, signed_utc
  FROM signing_requests WHERE request_id = $r;";
            command.Parameters.AddWithValue("$r", requestId ?? string.Empty);

            return ReadOneSigningRequest(command);
        }

        private static SigningRequestRow ReadOneSigningRequest(SqliteCommand command)
        {
            using var reader = command.ExecuteReader();

            if (!reader.Read())
            {
                return null;
            }

            return new SigningRequestRow(
                reader.GetString(0),
                reader.GetInt64(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4),
                reader.GetString(5),
                reader.GetString(6),
                reader.IsDBNull(7) ? null : reader.GetString(7),
                reader.IsDBNull(8) ? null : reader.GetString(8),
                reader.IsDBNull(9) ? null : reader.GetString(9),
                reader.IsDBNull(10) ? null : reader.GetString(10));
        }

        /// <summary>
        /// Records a paid PayPal event and the code it bought, or says why it
        /// bought nothing. Event id and capture id are both UNIQUE, so a replay
        /// of either kind loses the race in the database rather than in an
        /// if-statement.
        /// </summary>
        public PaymentRecord RecordPayment(
            string eventId,
            string transmissionId,
            string eventType,
            string captureId,
            string buyerEmail,
            string licensee,
            string originServerId,
            string codeHash,
            int activationsAllowed,
            int licenceDays,
            DateTimeOffset now)
        {
            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);

            if (Exists(connection, transaction, "SELECT 1 FROM webhook_events WHERE event_id = $id;", ("$id", eventId)))
            {
                return new PaymentRecord(PaymentOutcome.DuplicateEvent, 0);
            }

            if (!string.IsNullOrEmpty(captureId)
                && Exists(connection, transaction, "SELECT 1 FROM codes WHERE paypal_capture_id = $c;", ("$c", captureId)))
            {
                RecordEvent(connection, transaction, eventId, transmissionId, eventType, now, "duplicate_capture", null);
                transaction.Commit();

                return new PaymentRecord(PaymentOutcome.DuplicateCapture, 0);
            }

            Update(
                connection,
                transaction,
                @"INSERT INTO codes
                    (code_hash, created_utc, status, licensee, activations_allowed, licence_days,
                     source, paypal_event_id, paypal_capture_id, buyer_email, origin_server_id)
                  VALUES ($h, $t, $s, $l, $a, $d, 'paypal', $e, $c, $b, $o);",
                ("$h", codeHash),
                ("$t", LicenceFormat.Iso(now)),
                ("$s", CodeStatus.Active),
                ("$l", licensee),
                ("$a", activationsAllowed),
                ("$d", licenceDays),
                ("$e", eventId),
                ("$c", (object)captureId ?? DBNull.Value),
                ("$b", (object)buyerEmail ?? DBNull.Value),
                ("$o", (object)originServerId ?? DBNull.Value));

            var codeId = LastInsertId(connection, transaction);

            RecordEvent(connection, transaction, eventId, transmissionId, eventType, now, "code_created", codeId);
            transaction.Commit();

            return new PaymentRecord(PaymentOutcome.CodeCreated, codeId);
        }

        /// <summary>
        /// An event that was genuine and correctly signed but bought nothing - a
        /// type we do not act on, an amount below the floor. Recorded anyway: the
        /// question "did PayPal tell me about this and what did I do?" has to be
        /// answerable, and recording it also makes a redelivery of it a
        /// duplicate rather than a fresh decision.
        /// </summary>
        public bool RecordIgnoredEvent(
            string eventId,
            string transmissionId,
            string eventType,
            string outcome,
            DateTimeOffset now)
        {
            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);

            if (Exists(connection, transaction, "SELECT 1 FROM webhook_events WHERE event_id = $id;", ("$id", eventId)))
            {
                return false;
            }

            RecordEvent(connection, transaction, eventId, transmissionId, eventType, now, outcome, null);
            transaction.Commit();

            return true;
        }

        /// <summary>
        /// Marks the code a refunded or reversed capture bought as void, so it
        /// stops activating. Returns whether there was one.
        ///
        /// It does NOT revoke licences already minted from that code: the plugin
        /// verifies offline against an embedded public key and never calls home,
        /// so nothing can. A voided code stops the customer activating a fourth
        /// server after charging back; the servers they already activated keep
        /// working until the licence expires. Say so to anyone who asks rather
        /// than implying a revocation exists.
        /// </summary>
        public bool VoidCodeForCapture(string captureId, DateTimeOffset now)
        {
            return VoidBy("paypal_capture_id", captureId, "PayPal reversed capture " + captureId, now) == VoidOutcome.Voided;
        }

        /// <summary>
        /// The `void-code` command's void, by the hash of the code the operator
        /// was given. Exactly the same statement the refund path takes - see
        /// <see cref="VoidBy"/> - so there is one definition of what voided
        /// means, and a change to it cannot apply to refunds but not to the
        /// command or the other way round.
        ///
        /// It reports which of the three things happened, because the command
        /// has to distinguish "there is no such code" from "it was already
        /// void", and the second of those is a success.
        /// </summary>
        public VoidOutcome VoidCodeByHash(string codeHash, string reason, DateTimeOffset now)
        {
            return VoidBy("code_hash", codeHash, reason, now);
        }

        /// <summary>
        /// The one place a code becomes void.
        ///
        /// <paramref name="column"/> is never operator input: it is one of two
        /// literals passed by the two methods above, which is why it can be
        /// concatenated into the statement while every value stays a parameter.
        ///
        /// This does NOT revoke licences already minted from the code: the
        /// plugin verifies offline against an embedded public key and never
        /// calls home, so nothing here or anywhere can. A voided code stops the
        /// next activation; the servers already activated keep working until the
        /// licence expires. Both callers say so in their own output.
        /// </summary>
        private VoidOutcome VoidBy(string column, object value, string reason, DateTimeOffset now)
        {
            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);

            string status;

            using (var read = connection.CreateCommand())
            {
                read.Transaction = transaction;
                read.CommandText = "SELECT status FROM codes WHERE " + column + " = $v;";
                read.Parameters.AddWithValue("$v", value);

                var found = read.ExecuteScalar();

                status = found == null || found == DBNull.Value ? null : Convert.ToString(found, CultureInfo.InvariantCulture);
            }

            if (status == null)
            {
                transaction.Commit();

                return VoidOutcome.NoSuchCode;
            }

            if (string.Equals(status, CodeStatus.Void, StringComparison.Ordinal))
            {
                transaction.Commit();

                return VoidOutcome.AlreadyVoid;
            }

            Update(
                connection,
                transaction,
                "UPDATE codes SET status = $s, voided_utc = $t, void_reason = $r WHERE " + column + " = $v;",
                ("$s", CodeStatus.Void),
                ("$t", LicenceFormat.Iso(now)),
                ("$r", (object)reason ?? DBNull.Value),
                ("$v", value));

            transaction.Commit();

            return VoidOutcome.Voided;
        }

        /// <summary>
        /// Creates a code that no payment bought: a comp for a tester, a
        /// replacement for one that could not be delivered, a licence sold some
        /// other way. Recorded with source 'manual' so the vendor can tell those
        /// apart from sales when reconciling against PayPal.
        ///
        /// Reached from `issue-code` on the command line, and from the admin
        /// page's Issue form when one is configured - both through
        /// Management.CodeIssuing, which is the only caller that should exist.
        /// The command needs a shell on this box; the page needs the admin
        /// password, which is the whole barrier in front of it and is why
        /// Admin.AdminEndpoints is written the way it is.
        /// </summary>
        public long CreateManualCode(
            string codeHash,
            string licensee,
            int activationsAllowed,
            int licenceDays,
            string note,
            DateTimeOffset now)
        {
            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);

            Update(
                connection,
                transaction,
                @"INSERT INTO codes
                    (code_hash, created_utc, status, licensee, activations_allowed, licence_days, source, buyer_email)
                  VALUES ($h, $t, $s, $l, $a, $d, 'manual', $n);",
                ("$h", codeHash),
                ("$t", LicenceFormat.Iso(now)),
                ("$s", CodeStatus.Active),
                ("$l", licensee),
                ("$a", activationsAllowed),
                ("$d", licenceDays),
                ("$n", (object)note ?? DBNull.Value));

            var id = LastInsertId(connection, transaction);

            transaction.Commit();

            return id;
        }

        /// <summary>
        /// Creates or updates the code a reseller system sold, keyed by the
        /// reseller's own reference so that repeating a call changes nothing.
        ///
        /// Only the HASH of the code arrives; the code itself never reaches this
        /// service. The licence is for the vendor's paid-until date, so
        /// expires_utc is set here and first_activated_utc is left alone: an
        /// activation must not move a date the vendor decided.
        ///
        /// HashConflict, not an overwrite, when the reference already has a
        /// different hash or the hash already belongs to another code: a code
        /// the customer holds must never be silently swapped for another.
        /// </summary>
        public VendorUpsertResult UpsertVendorCode(
            string vendorRef,
            string codeHash,
            string licensee,
            int seats,
            DateTimeOffset expiresUtc,
            bool voided,
            string voidReason,
            DateTimeOffset now)
        {
            return UpsertVendorCode(
                vendorRef,
                codeHash,
                licensee,
                seats,
                expiresUtc,
                voided ? CodeStatus.Void : CodeStatus.Active,
                voided ? voidReason : null,
                now);
        }

        /// <summary>
        /// The same, for any of the three states the portal can put a code in.
        /// <paramref name="reason"/> belongs to the state: why it is void, or
        /// why it is suspended; an active code has none.
        ///
        /// SUSPENDED IS A HOLD, NOT AN ENDING. Nothing is released and no seat
        /// is freed: every server on the code is answered "revoked" at its next
        /// check and refuses new single sign-ons, and setting the code back to
        /// active brings all of them back with the licences they already hold.
        /// </summary>
        public VendorUpsertResult UpsertVendorCode(
            string vendorRef,
            string codeHash,
            string licensee,
            int seats,
            DateTimeOffset expiresUtc,
            string status,
            string reason,
            DateTimeOffset now)
        {
            if (string.IsNullOrWhiteSpace(vendorRef))
            {
                throw new ArgumentException("a vendor code needs a reference", nameof(vendorRef));
            }

            if (status != CodeStatus.Active && status != CodeStatus.Void && status != CodeStatus.Suspended)
            {
                throw new ArgumentException("'" + status + "' is not a state a vendor code can be put in", nameof(status));
            }

            var voided = status == CodeStatus.Void;
            var suspended = status == CodeStatus.Suspended;
            var voidReason = voided ? (object)reason ?? DBNull.Value : DBNull.Value;
            var suspendReason = suspended ? (object)reason ?? DBNull.Value : DBNull.Value;

            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);

            string currentHash = null;
            string currentStatus = null;
            string currentLicensee = null;
            string currentReason = null;
            int currentSeats = 0;
            string currentExpires = null;
            var found = false;

            using (var read = connection.CreateCommand())
            {
                read.Transaction = transaction;
                read.CommandText =
                    "SELECT code_hash, status, licensee, activations_allowed, expires_utc, "
                    + "CASE WHEN status = 'suspended' THEN suspend_reason ELSE void_reason END "
                    + "FROM codes WHERE vendor_ref = $r;";
                read.Parameters.AddWithValue("$r", vendorRef);

                using var reader = read.ExecuteReader();

                if (reader.Read())
                {
                    found = true;
                    currentHash = reader.GetString(0);
                    currentStatus = reader.GetString(1);
                    currentLicensee = reader.GetString(2);
                    currentSeats = reader.GetInt32(3);
                    currentExpires = reader.IsDBNull(4) ? null : reader.GetString(4);
                    currentReason = reader.IsDBNull(5) ? null : reader.GetString(5);
                }
            }

            if (!found)
            {
                if (Exists(connection, transaction, "SELECT 1 FROM codes WHERE code_hash = $h;", ("$h", codeHash)))
                {
                    return VendorUpsertResult.HashConflict;
                }

                Update(
                    connection,
                    transaction,
                    @"INSERT INTO codes
                        (code_hash, created_utc, status, licensee, activations_allowed, licence_days, expires_utc,
                         source, vendor_ref, voided_utc, void_reason, suspended_utc, suspend_reason)
                      VALUES ($h, $t, $s, $l, $a, 365, $e, 'vendor', $r, $v, $x, $u, $y);",
                    ("$h", codeHash),
                    ("$t", LicenceFormat.Iso(now)),
                    ("$s", status),
                    ("$l", licensee),
                    ("$a", seats),
                    ("$e", LicenceFormat.Iso(expiresUtc)),
                    ("$r", vendorRef),
                    ("$v", voided ? (object)LicenceFormat.Iso(now) : DBNull.Value),
                    ("$x", voidReason),
                    ("$u", suspended ? (object)LicenceFormat.Iso(now) : DBNull.Value),
                    ("$y", suspendReason));

                transaction.Commit();

                return VendorUpsertResult.Created;
            }

            if (!string.Equals(currentHash, codeHash, StringComparison.Ordinal))
            {
                return VendorUpsertResult.HashConflict;
            }

            var expires = LicenceFormat.Iso(expiresUtc);

            if (currentSeats == seats
                && string.Equals(currentExpires, expires, StringComparison.Ordinal)
                && string.Equals(currentStatus, status, StringComparison.Ordinal)
                && string.Equals(currentLicensee, licensee, StringComparison.Ordinal)
                && ((!voided && !suspended) || string.Equals(currentReason, reason, StringComparison.Ordinal)))
            {
                return VendorUpsertResult.Unchanged;
            }

            // voided_utc keeps the moment the code FIRST went void: a repeat
            // call with a new reason must not make a refund look more recent.
            Update(
                connection,
                transaction,
                @"UPDATE codes
                     SET activations_allowed = $a, expires_utc = $e, status = $s, licensee = $l,
                         voided_utc = CASE WHEN $void = 0 THEN NULL ELSE COALESCE(voided_utc, $t) END,
                         void_reason = $x,
                         suspended_utc = CASE WHEN $held = 0 THEN NULL ELSE COALESCE(suspended_utc, $t) END,
                         suspend_reason = $y
                   WHERE vendor_ref = $r;",
                ("$a", seats),
                ("$e", expires),
                ("$s", status),
                ("$l", licensee),
                ("$void", voided ? 1 : 0),
                ("$held", suspended ? 1 : 0),
                ("$t", LicenceFormat.Iso(now)),
                ("$x", voidReason),
                ("$y", suspendReason),
                ("$r", vendorRef));

            transaction.Commit();

            return VendorUpsertResult.Updated;
        }

        /// <summary>
        /// The vendor's view of one code: state, seats and every activation,
        /// released ones included, so the portal can show history and which
        /// servers can be released. Null for an unknown reference.
        /// </summary>
        public VendorLicenceRow FindVendorCode(string vendorRef)
        {
            if (string.IsNullOrWhiteSpace(vendorRef))
            {
                return null;
            }

            using var connection = Open();

            long id;
            string status;
            int seats;
            DateTimeOffset? expires;

            using (var command = connection.CreateCommand())
            {
                command.CommandText =
                    "SELECT id, status, activations_allowed, expires_utc FROM codes WHERE vendor_ref = $r;";
                command.Parameters.AddWithValue("$r", vendorRef);

                using var reader = command.ExecuteReader();

                if (!reader.Read())
                {
                    return null;
                }

                id = reader.GetInt64(0);
                status = reader.GetString(1);
                seats = reader.GetInt32(2);

                // Null, not a made-up date: a code the vendor API created always
                // has one, but an ADOPTED PayPal or manual code that was never
                // activated has none until the portal's first PUT sets it. This
                // used to read DateTimeOffset.MinValue, which went on the wire
                // as 0001-01-01 - a licence that looks expired two thousand
                // years ago rather than one that has not started.
                expires = reader.IsDBNull(3) ? (DateTimeOffset?)null : ParseIso(reader.GetString(3));
            }

            var activations = ReadVendorActivations(connection, null, "a.code_id = $c", ("$c", id))
                .Select(a => a.Activation)
                .ToList();

            return new VendorLicenceRow(vendorRef, status, seats, expires, activations);
        }

        /// <summary>
        /// Counts a status check against the activation that holds the licence
        /// with this fingerprint - the original licence or any renewal of it.
        /// False, and nothing written, for a fingerprint this store never
        /// handed out.
        ///
        /// A status check does not touch last_seen_utc (that is the last
        /// ACTIVATION, and the vendor API reports it as such), so unlike
        /// <see cref="Activate"/> this has a transaction of its own. Released
        /// activations and void codes are counted too: the server really did
        /// ask, and was answered "revoked".
        ///
        /// A <paramref name="pluginVersion"/> replaces the activation's, in the
        /// same transaction: it is what that server runs today, where the
        /// activation only knew what it ran when it last activated. Null (a
        /// plugin that does not send one) leaves the stored version alone.
        /// </summary>
        public bool RecordStatusCheckin(string fingerprint, DateTimeOffset now, string pluginVersion = null)
        {
            if (string.IsNullOrWhiteSpace(fingerprint))
            {
                return false;
            }

            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);

            long activationId;

            using (var command = connection.CreateCommand())
            {
                command.Transaction = transaction;
                command.CommandText = @"
SELECT activation_id FROM signing_requests WHERE fingerprint = $f
UNION ALL
SELECT activation_id FROM renewed_licences WHERE fingerprint = $f
LIMIT 1;";
                command.Parameters.AddWithValue("$f", fingerprint);

                var found = command.ExecuteScalar();

                if (found == null || found == DBNull.Value)
                {
                    return false;
                }

                activationId = Convert.ToInt64(found, CultureInfo.InvariantCulture);
            }

            RecordCheckin(connection, transaction, activationId, now);

            if (pluginVersion != null)
            {
                Update(
                    connection,
                    transaction,
                    "UPDATE activations SET plugin_version = $v WHERE id = $id;",
                    ("$v", pluginVersion),
                    ("$id", activationId));
            }

            transaction.Commit();

            return true;
        }

        /// <summary>
        /// Check-ins per server per day for one vendor code, between two UTC
        /// days inclusive (YYYY-MM-DD), ordered by day then server id. Only
        /// days with a check are listed. Released activations are included:
        /// their history happened. Null for an unknown reference.
        ///
        /// One read transaction, so the code lookup and the rows agree.
        /// </summary>
        public IReadOnlyList<CheckinRow> ReadVendorCheckins(string vendorRef, string fromDay, string toDay)
        {
            if (string.IsNullOrWhiteSpace(vendorRef))
            {
                return null;
            }

            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: true);

            long codeId;

            using (var command = connection.CreateCommand())
            {
                command.Transaction = transaction;
                command.CommandText = "SELECT id FROM codes WHERE vendor_ref = $r;";
                command.Parameters.AddWithValue("$r", vendorRef);

                var found = command.ExecuteScalar();

                if (found == null || found == DBNull.Value)
                {
                    return null;
                }

                codeId = Convert.ToInt64(found, CultureInfo.InvariantCulture);
            }

            var rows = new List<CheckinRow>();

            using (var command = connection.CreateCommand())
            {
                command.Transaction = transaction;

                // Days are YYYY-MM-DD, so string order is date order and
                // BETWEEN is the inclusive range it reads as.
                command.CommandText = @"
SELECT a.server_id, k.day, k.checks
  FROM activation_checkins k JOIN activations a ON a.id = k.activation_id
 WHERE a.code_id = $c AND k.day BETWEEN $from AND $to AND k.checks > 0
 ORDER BY k.day, a.server_id;";
                command.Parameters.AddWithValue("$c", codeId);
                command.Parameters.AddWithValue("$from", fromDay);
                command.Parameters.AddWithValue("$to", toDay);

                using var reader = command.ExecuteReader();

                while (reader.Read())
                {
                    rows.Add(new CheckinRow(reader.GetString(0), reader.GetString(1), reader.GetInt32(2)));
                }
            }

            transaction.Commit();

            return rows;
        }

        /// <summary>The UTC day a moment falls on, as activation_checkins stores it.</summary>
        public static string CheckinDay(DateTimeOffset moment)
        {
            return moment.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        }

        /// <summary>
        /// Adds one to today's count for the activation, inside the caller's
        /// write transaction.
        ///
        /// Pruning rides along on the first check-in of each UTC day this
        /// process sees, rather than on a timer: the hosted services this
        /// service has (the signing daemon, the mail queue) are only there
        /// when signing or mail is configured, so neither is a place every
        /// deployment runs, and a background loop of its own would be one
        /// more thing to start, stop and test for a DELETE that takes
        /// milliseconds once a day. A deployment nobody checks in to adds no
        /// rows, so it has nothing to prune either. The marker is set before
        /// the caller commits; a rollback only postpones pruning to tomorrow,
        /// which is harmless.
        /// </summary>
        private void RecordCheckin(SqliteConnection connection, SqliteTransaction transaction, long activationId, DateTimeOffset now)
        {
            var today = CheckinDay(now);

            Update(
                connection,
                transaction,
                @"INSERT INTO activation_checkins (activation_id, day, checks) VALUES ($a, $d, 1)
                  ON CONFLICT (activation_id, day) DO UPDATE SET checks = checks + 1;",
                ("$a", activationId),
                ("$d", today));

            if (string.Equals(System.Threading.Volatile.Read(ref _checkinsPrunedOn), today, StringComparison.Ordinal))
            {
                return;
            }

            // Keeps CheckinRetentionDays days, today included.
            Update(
                connection,
                transaction,
                "DELETE FROM activation_checkins WHERE day < $cut;",
                ("$cut", CheckinDay(now.AddDays(-(CheckinRetentionDays - 1)))));

            System.Threading.Volatile.Write(ref _checkinsPrunedOn, today);
        }

        /// <summary>
        /// Every code the vendor API does not manage yet - PayPal sales, codes
        /// from `issue-code`, anything sold before the portal existed - with
        /// their activations, so the portal can offer to import them. Void
        /// codes are included: the portal shows them rather than pretending
        /// the sale never happened.
        ///
        /// ALSO every code ADOPTED UNDER ITS IMPORT REF - `el-` and the first
        /// 32 hex of its own hash, the ref the portal's import gives a code
        /// (embylicence.ImportRef) - with that ref in ImportRef. The portal
        /// adopts before it writes its own row, so an import that failed in
        /// between left a code that was no longer unmanaged and not in the
        /// portal either: invisible on both sides, with no button to finish
        /// it. The portal lists these again, minus the ones it has a row for,
        /// and importing one finishes it (adopt is idempotent for the same
        /// ref). A code adopted under any other ref is managed and stays out.
        ///
        /// One read transaction (deferred: it takes no write lock), so the
        /// codes and their activations are as of the same moment: an
        /// activation that lands between two separate queries would otherwise
        /// belong to a code the first one did not return, or be missing from
        /// one it did.
        /// </summary>
        /// <summary>
        /// Unmanaged, or adopted under exactly its import ref. substr counts
        /// from 1; code_hash is 64 lowercase hex, so this is the same string
        /// the portal builds.
        /// </summary>
        private const string UnmanagedOrImportAdopted =
            "(vendor_ref IS NULL OR vendor_ref = 'el-' || substr(code_hash, 1, 32))";

        public IReadOnlyList<UnmanagedCodeRow> ListUnmanagedCodes()
        {
            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: true);

            var rows = new List<UnmanagedCodeRow>();
            var byId = new Dictionary<long, List<VendorActivationRow>>();

            using (var command = connection.CreateCommand())
            {
                command.Transaction = transaction;
                command.CommandText =
                    @"SELECT id, code_hash, licensee, buyer_email, activations_allowed, status, source,
                             created_utc, expires_utc, licence_days, vendor_ref
                        FROM codes WHERE " + UnmanagedOrImportAdopted + @" ORDER BY created_utc, id;";

                using var reader = command.ExecuteReader();

                while (reader.Read())
                {
                    var activations = new List<VendorActivationRow>();

                    byId[reader.GetInt64(0)] = activations;

                    rows.Add(new UnmanagedCodeRow(
                        reader.GetString(1),
                        reader.GetString(2),
                        reader.IsDBNull(3) ? null : reader.GetString(3),
                        reader.GetInt32(4),
                        reader.GetString(5),
                        reader.GetString(6),
                        ParseIso(reader.GetString(7)),
                        reader.IsDBNull(8) ? (DateTimeOffset?)null : ParseIso(reader.GetString(8)),
                        reader.GetInt32(9),
                        activations,
                        reader.IsDBNull(10) ? null : reader.GetString(10)));
                }
            }

            foreach (var (codeId, activation) in ReadVendorActivations(
                connection,
                transaction,
                "a.code_id IN (SELECT id FROM codes WHERE " + UnmanagedOrImportAdopted + ")"))
            {
                if (byId.TryGetValue(codeId, out var list))
                {
                    list.Add(activation);
                }
            }

            transaction.Commit();

            return rows;
        }

        /// <summary>
        /// Puts a code that already exists - found by its hash - under the
        /// vendor API's management by giving it <paramref name="vendorRef"/>.
        /// NOTHING else about the code changes: not its status, seats, expiry,
        /// licensee, source or activations. The portal's next PUT on the ref
        /// decides those, through the ordinary update path.
        ///
        /// Repeating the call with the same ref and hash is Adopted again
        /// (AlreadyAdopted), so the portal can retry after losing an answer. A
        /// code that is already under another ref - including one the portal
        /// created itself - is never moved: a second ref would let two orders
        /// both believe they own the same customer's code.
        ///
        /// One immediate transaction, and the UPDATE is guarded by
        /// vendor_ref IS NULL as well: two racing adopts of the same code
        /// cannot both win, whichever check they passed first.
        /// </summary>
        public VendorAdoptResult AdoptVendorCode(string vendorRef, string codeHash)
        {
            if (string.IsNullOrWhiteSpace(vendorRef))
            {
                throw new ArgumentException("a vendor code needs a reference", nameof(vendorRef));
            }

            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);

            long id;
            string currentRef;

            using (var read = connection.CreateCommand())
            {
                read.Transaction = transaction;
                read.CommandText = "SELECT id, vendor_ref FROM codes WHERE code_hash = $h;";
                read.Parameters.AddWithValue("$h", codeHash);

                using var reader = read.ExecuteReader();

                if (!reader.Read())
                {
                    return VendorAdoptResult.NotFound;
                }

                id = reader.GetInt64(0);
                currentRef = reader.IsDBNull(1) ? null : reader.GetString(1);
            }

            if (string.Equals(currentRef, vendorRef, StringComparison.Ordinal))
            {
                return VendorAdoptResult.AlreadyAdopted;
            }

            if (currentRef != null)
            {
                return VendorAdoptResult.AlreadyManaged;
            }

            if (Exists(connection, transaction, "SELECT 1 FROM codes WHERE vendor_ref = $r;", ("$r", vendorRef)))
            {
                return VendorAdoptResult.RefInUse;
            }

            var changed = Update(
                connection,
                transaction,
                "UPDATE codes SET vendor_ref = $r WHERE id = $id AND vendor_ref IS NULL;",
                ("$r", vendorRef),
                ("$id", id));

            if (changed != 1)
            {
                return VendorAdoptResult.AlreadyManaged;
            }

            transaction.Commit();

            return VendorAdoptResult.Adopted;
        }

        /// <summary>
        /// The activations the vendor API reports, released ones included, in
        /// the order the servers first appeared. Shared by the GET by ref and
        /// the unmanaged list so the two cannot describe one activation two
        /// ways.
        /// </summary>
        private static List<(long CodeId, VendorActivationRow Activation)> ReadVendorActivations(
            SqliteConnection connection,
            SqliteTransaction transaction,
            string where,
            params (string Name, object Value)[] parameters)
        {
            using var command = connection.CreateCommand();

            command.Transaction = transaction;
            command.CommandText =
                "SELECT a.code_id, a.server_id, a.plugin_version, a.first_seen_utc, a.last_seen_utc, a.released_utc "
                + "FROM activations a WHERE " + where + " ORDER BY a.code_id, a.first_seen_utc, a.id;";

            foreach (var (name, value) in parameters)
            {
                command.Parameters.AddWithValue(name, value);
            }

            var rows = new List<(long, VendorActivationRow)>();

            using var reader = command.ExecuteReader();

            while (reader.Read())
            {
                rows.Add((
                    reader.GetInt64(0),
                    new VendorActivationRow(
                        reader.GetString(1),
                        reader.IsDBNull(2) ? null : reader.GetString(2),
                        ParseIso(reader.GetString(3)),
                        ParseIso(reader.GetString(4)),
                        reader.IsDBNull(5) ? (DateTimeOffset?)null : ParseIso(reader.GetString(5)))));
            }

            return rows;
        }

        /// <summary>
        /// Frees the seat a server holds. The activation row stays, marked
        /// released: the server's licence is then reported revoked, and the
        /// server can only come back if a seat is free.
        /// </summary>
        public ReleaseResult ReleaseVendorActivation(string vendorRef, string serverId, DateTimeOffset now)
        {
            if (string.IsNullOrWhiteSpace(vendorRef) || string.IsNullOrWhiteSpace(serverId))
            {
                return ReleaseResult.NotFound;
            }

            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);

            long activationId;
            var released = false;

            using (var command = connection.CreateCommand())
            {
                command.Transaction = transaction;
                command.CommandText =
                    @"SELECT a.id, a.released_utc IS NOT NULL
                        FROM activations a JOIN codes c ON c.id = a.code_id
                       WHERE c.vendor_ref = $r AND a.server_key = $k;";
                command.Parameters.AddWithValue("$r", vendorRef);
                command.Parameters.AddWithValue("$k", serverId.Trim().ToLowerInvariant());

                using var reader = command.ExecuteReader();

                if (!reader.Read())
                {
                    return ReleaseResult.NotFound;
                }

                activationId = reader.GetInt64(0);
                released = reader.GetInt64(1) != 0;
            }

            if (released)
            {
                return ReleaseResult.AlreadyReleased;
            }

            Update(
                connection,
                transaction,
                "UPDATE activations SET released_utc = $t WHERE id = $id;",
                ("$t", LicenceFormat.Iso(now)),
                ("$id", activationId));

            transaction.Commit();

            return ReleaseResult.Released;
        }

        /// <summary>
        /// True when the activation that carries this licence fingerprint has
        /// been released. Kept apart from <see cref="FindCodeByLicenceFingerprint"/>
        /// because that answers per code and this is per activation.
        /// </summary>
        public bool IsLicenceReleased(string fingerprint)
        {
            if (string.IsNullOrWhiteSpace(fingerprint))
            {
                return false;
            }

            using var connection = Open();
            using var command = connection.CreateCommand();

            // A renewed licence belongs to the same activation as the one it
            // replaced, so releasing the activation revokes all of them.
            command.CommandText = @"
SELECT 1 FROM activations a
 WHERE a.released_utc IS NOT NULL
   AND a.id IN (SELECT activation_id FROM signing_requests WHERE fingerprint = $f
                UNION ALL
                SELECT activation_id FROM renewed_licences WHERE fingerprint = $f)
 LIMIT 1;";
            command.Parameters.AddWithValue("$f", fingerprint);

            return command.ExecuteScalar() != null;
        }

        /// <summary>
        /// What the licence with this fingerprint says, as far as renewing it
        /// needs: whose it is, which server it is for, and when it expires.
        /// Null for a fingerprint this store never handed out.
        ///
        /// The licensee and server always come from the activation's signing
        /// request, the terms fixed at first activation; only the expiry differs
        /// between the original licence and a renewed one, and for a renewed one
        /// it is read from renewed_licences.
        /// </summary>
        public HeldLicence FindHeldLicence(string fingerprint)
        {
            if (string.IsNullOrWhiteSpace(fingerprint))
            {
                return null;
            }

            using var connection = Open();
            using var command = connection.CreateCommand();

            command.CommandText = @"
SELECT activation_id, code_id, licensee, server_id, expires_utc
  FROM signing_requests WHERE fingerprint = $f
UNION ALL
SELECT r.activation_id, r.code_id, s.licensee, s.server_id, r.expires_utc
  FROM renewed_licences r JOIN signing_requests s ON s.activation_id = r.activation_id
 WHERE r.fingerprint = $f
LIMIT 1;";
            command.Parameters.AddWithValue("$f", fingerprint);

            using var reader = command.ExecuteReader();

            if (!reader.Read())
            {
                return null;
            }

            return new HeldLicence(
                reader.GetInt64(0),
                reader.GetInt64(1),
                reader.GetString(2),
                reader.GetString(3),
                ParseIso(reader.GetString(4)));
        }

        /// <summary>
        /// Records a licence the status check renewed, and makes it the
        /// activation's current one. Recording the same licence twice is fine:
        /// RS256 PKCS#1 v1.5 is deterministic, so renewing the same licence for
        /// the same expiry in the same second yields the same fingerprint, and
        /// the row that is already there says everything the second would. See
        /// renewed_licences in <see cref="Initialise"/> for why it is a table of
        /// its own.
        /// </summary>
        public void RecordRenewedLicence(HeldLicence renewing, IssuedLicence licence)
        {
            if (renewing == null)
            {
                throw new ArgumentNullException(nameof(renewing));
            }

            if (licence == null)
            {
                throw new ArgumentNullException(nameof(licence));
            }

            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);

            Update(
                connection,
                transaction,
                @"INSERT OR IGNORE INTO renewed_licences (fingerprint, activation_id, code_id, key_id, issued_at_utc, expires_utc)
                  VALUES ($f, $a, $c, $k, $i, $e);",
                ("$f", licence.Fingerprint),
                ("$a", renewing.ActivationId),
                ("$c", renewing.CodeId),
                ("$k", licence.KeyId),
                ("$i", LicenceFormat.Iso(licence.IssuedAt)),
                ("$e", LicenceFormat.Iso(licence.ExpiresAt)));

            Update(
                connection,
                transaction,
                "UPDATE activations SET last_fingerprint = $f WHERE id = $id;",
                ("$f", licence.Fingerprint),
                ("$id", renewing.ActivationId));

            transaction.Commit();
        }

        /// <summary>Read-only, for /healthz and for answering support questions.</summary>
        public CodeRow FindCode(string codeHash)
        {
            using var connection = Open();

            return ReadCode(connection, null, codeHash);
        }

        public IReadOnlyList<ActivationRow> ActivationsFor(long codeId)
        {
            using var connection = Open();
            using var command = connection.CreateCommand();

            command.CommandText =
                "SELECT server_id, first_seen_utc, last_seen_utc, issue_count, plugin_version, last_fingerprint "
                + "FROM activations WHERE code_id = $c ORDER BY first_seen_utc;";
            command.Parameters.AddWithValue("$c", codeId);

            var rows = new List<ActivationRow>();

            using var reader = command.ExecuteReader();

            while (reader.Read())
            {
                rows.Add(new ActivationRow(
                    reader.GetString(0),
                    reader.GetString(1),
                    reader.GetString(2),
                    reader.GetInt32(3),
                    reader.IsDBNull(4) ? null : reader.GetString(4),
                    reader.IsDBNull(5) ? null : reader.GetString(5)));
            }

            return rows;
        }

        /// <summary>
        /// Every code, with its activation count, for `list-codes`. One query
        /// and a correlated count rather than a row per activation: the vendor's
        /// whole customer list is a few hundred rows at most, and reading it in
        /// one go means the table cannot show two codes as of different moments.
        /// </summary>
        public IReadOnlyList<CodeSummary> ListCodes()
        {
            using var connection = Open();
            using var command = connection.CreateCommand();

            command.CommandText = CodeSummarySelect + " ORDER BY c.created_utc, c.id;";

            return ReadSummaries(command);
        }

        /// <summary>Everything about one code, found by the hash of the code the customer typed.</summary>
        public CodeSummary FindCodeByHash(string codeHash)
        {
            using var connection = Open();
            using var command = connection.CreateCommand();

            command.CommandText = CodeSummarySelect + " WHERE c.code_hash = $h;";
            command.Parameters.AddWithValue("$h", codeHash);

            var rows = ReadSummaries(command);

            return rows.Count == 1 ? rows[0] : null;
        }

        /// <summary>
        /// Codes whose hash starts with <paramref name="prefix"/> - how the log
        /// tag in `code=9f2a1c3e5b7d` is turned back into a code. A list rather
        /// than one row because a short enough prefix can match more than one,
        /// and the caller must say so rather than picking one.
        /// </summary>
        public IReadOnlyList<CodeSummary> FindCodesByHashPrefix(string prefix)
        {
            using var connection = Open();
            using var command = connection.CreateCommand();

            // ESCAPE, because a prefix is operator input and LIKE would
            // otherwise read % and _ in it as wildcards.
            command.CommandText = CodeSummarySelect
                + " WHERE c.code_hash LIKE $p ESCAPE '\\' ORDER BY c.created_utc, c.id;";
            command.Parameters.AddWithValue(
                "$p",
                prefix.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_") + "%");

            return ReadSummaries(command);
        }

        private const string CodeSummarySelect = @"
SELECT c.id, c.code_hash, c.created_utc, c.status, c.licensee, c.activations_allowed, c.licence_days,
       c.expires_utc, c.first_activated_utc, c.source, c.paypal_event_id, c.paypal_capture_id,
       c.buyer_email, c.origin_server_id, c.voided_utc, c.void_reason,
       (SELECT COUNT(*) FROM activations a WHERE a.code_id = c.id AND a.released_utc IS NULL) AS activations_used
  FROM codes c";

        private static IReadOnlyList<CodeSummary> ReadSummaries(SqliteCommand command)
        {
            var rows = new List<CodeSummary>();

            using var reader = command.ExecuteReader();

            while (reader.Read())
            {
                rows.Add(new CodeSummary
                {
                    Id = reader.GetInt64(0),
                    CodeHash = reader.GetString(1),
                    CreatedUtc = ParseIso(reader.GetString(2)),
                    Status = reader.GetString(3),
                    Licensee = reader.GetString(4),
                    ActivationsAllowed = reader.GetInt32(5),
                    LicenceDays = reader.GetInt32(6),
                    ExpiresUtc = reader.IsDBNull(7) ? (DateTimeOffset?)null : ParseIso(reader.GetString(7)),
                    FirstActivatedUtc = reader.IsDBNull(8) ? (DateTimeOffset?)null : ParseIso(reader.GetString(8)),
                    Source = reader.GetString(9),
                    PayPalEventId = reader.IsDBNull(10) ? null : reader.GetString(10),
                    PayPalCaptureId = reader.IsDBNull(11) ? null : reader.GetString(11),
                    BuyerEmailOrNote = reader.IsDBNull(12) ? null : reader.GetString(12),
                    OriginServerId = reader.IsDBNull(13) ? null : reader.GetString(13),
                    VoidedUtc = reader.IsDBNull(14) ? (DateTimeOffset?)null : ParseIso(reader.GetString(14)),
                    VoidReason = reader.IsDBNull(15) ? null : reader.GetString(15),
                    ActivationsUsed = reader.GetInt32(16),
                });
            }

            return rows;
        }

        private SqliteConnection Open()
        {
            var connection = new SqliteConnection(_connectionString);

            connection.Open();

            return connection;
        }

        private static CodeRow ReadCode(SqliteConnection connection, SqliteTransaction transaction, string codeHash)
        {
            using var command = connection.CreateCommand();

            command.Transaction = transaction;
            command.CommandText =
                "SELECT id, status, licensee, activations_allowed, licence_days, expires_utc, buyer_email "
                + "FROM codes WHERE code_hash = $h;";
            command.Parameters.AddWithValue("$h", codeHash);

            using var reader = command.ExecuteReader();

            if (!reader.Read())
            {
                return null;
            }

            return new CodeRow(
                reader.GetInt64(0),
                reader.GetString(1),
                reader.GetString(2),
                reader.GetInt32(3),
                reader.GetInt32(4),
                reader.IsDBNull(5) ? (DateTimeOffset?)null : ParseIso(reader.GetString(5)),
                reader.IsDBNull(6) ? null : reader.GetString(6));
        }

        private static long? ReadActivation(SqliteConnection connection, SqliteTransaction transaction, long codeId, string serverKey)
        {
            using var command = connection.CreateCommand();

            command.Transaction = transaction;
            command.CommandText = "SELECT id FROM activations WHERE code_id = $c AND server_key = $k;";
            command.Parameters.AddWithValue("$c", codeId);
            command.Parameters.AddWithValue("$k", serverKey);

            var value = command.ExecuteScalar();

            return value == null || value == DBNull.Value ? (long?)null : Convert.ToInt64(value, CultureInfo.InvariantCulture);
        }

        private static bool IsReleased(SqliteConnection connection, SqliteTransaction transaction, long activationId)
        {
            return Exists(
                connection,
                transaction,
                "SELECT 1 FROM activations WHERE id = $id AND released_utc IS NOT NULL;",
                ("$id", activationId));
        }

        private static int CountActivations(SqliteConnection connection, SqliteTransaction transaction, long codeId)
        {
            using var command = connection.CreateCommand();

            command.Transaction = transaction;
            command.CommandText = "SELECT COUNT(*) FROM activations WHERE code_id = $c AND released_utc IS NULL;";
            command.Parameters.AddWithValue("$c", codeId);

            return Convert.ToInt32(command.ExecuteScalar(), CultureInfo.InvariantCulture);
        }

        private static void RecordEvent(
            SqliteConnection connection,
            SqliteTransaction transaction,
            string eventId,
            string transmissionId,
            string eventType,
            DateTimeOffset now,
            string outcome,
            long? codeId)
        {
            Update(
                connection,
                transaction,
                @"INSERT INTO webhook_events (event_id, transmission_id, event_type, received_utc, outcome, code_id)
                  VALUES ($i, $t, $y, $r, $o, $c);",
                ("$i", eventId),
                ("$t", (object)transmissionId ?? DBNull.Value),
                ("$y", (object)eventType ?? DBNull.Value),
                ("$r", LicenceFormat.Iso(now)),
                ("$o", outcome),
                ("$c", codeId.HasValue ? (object)codeId.Value : DBNull.Value));
        }

        private static bool Exists(
            SqliteConnection connection,
            SqliteTransaction transaction,
            string sql,
            params (string Name, object Value)[] parameters)
        {
            using var command = connection.CreateCommand();

            command.Transaction = transaction;
            command.CommandText = sql;

            foreach (var (name, value) in parameters)
            {
                command.Parameters.AddWithValue(name, value);
            }

            return command.ExecuteScalar() != null;
        }

        private static long LastInsertId(SqliteConnection connection, SqliteTransaction transaction)
        {
            using var command = connection.CreateCommand();

            command.Transaction = transaction;
            command.CommandText = "SELECT last_insert_rowid();";

            return Convert.ToInt64(command.ExecuteScalar(), CultureInfo.InvariantCulture);
        }

        private static int Update(
            SqliteConnection connection,
            SqliteTransaction transaction,
            string sql,
            params (string Name, object Value)[] parameters)
        {
            using var command = connection.CreateCommand();

            command.Transaction = transaction;
            command.CommandText = sql;

            foreach (var (name, value) in parameters)
            {
                command.Parameters.AddWithValue(name, value);
            }

            return command.ExecuteNonQuery();
        }

        /// <summary>
        /// Adds a column to an existing table, once. Reads the table's own shape
        /// rather than tracking a version number: there is exactly one deployment
        /// of this service and a schema version table it could get out of step
        /// with would be one more thing to be wrong.
        /// </summary>
        private static void AddColumnIfMissing(SqliteConnection connection, string table, string column, string type)
        {
            using (var check = connection.CreateCommand())
            {
                check.CommandText = "SELECT COUNT(*) FROM pragma_table_info($t) WHERE name = $c;";
                check.Parameters.AddWithValue("$t", table);
                check.Parameters.AddWithValue("$c", column);

                if (Convert.ToInt32(check.ExecuteScalar(), CultureInfo.InvariantCulture) > 0)
                {
                    return;
                }
            }

            Execute(connection, "ALTER TABLE " + table + " ADD COLUMN " + column + " " + type + ";");
        }

        private static void Execute(SqliteConnection connection, string sql)
        {
            Execute(connection, null, sql);
        }

        private static void Execute(SqliteConnection connection, SqliteTransaction transaction, string sql)
        {
            using var command = connection.CreateCommand();

            command.Transaction = transaction;
            command.CommandText = sql;
            command.ExecuteNonQuery();
        }

        private static DateTimeOffset ParseIso(string value)
        {
            return DateTimeOffset.ParseExact(
                value,
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
        }
    }

    /// <summary>How a <see cref="LicenceStore"/> may touch the file it points at.</summary>
    public enum StoreAccess
    {
        /// <summary>The service and `issue-code`: create the database and the schema if they are not there.</summary>
        CreateIfMissing,

        /// <summary>`void-code`: writes, but will not bring a store into existence.</summary>
        ExistingOnly,

        /// <summary>`list-codes`, `show-code`, `list-outbox`: cannot create and cannot write.</summary>
        ReadOnly,
    }

    public enum VoidOutcome
    {
        /// <summary>Nothing in this store has that hash.</summary>
        NoSuchCode,

        /// <summary>It was already void. Voiding again changes nothing, and that is not a failure.</summary>
        AlreadyVoid,

        /// <summary>It was usable and now is not.</summary>
        Voided,
    }

    /// <summary>
    /// One code as the management commands see it: every column of the row plus
    /// the number of servers it has been activated onto.
    ///
    /// It carries the code's HASH and never the code. There is no field here for
    /// one and there cannot be: the store has never held it.
    /// </summary>
    public sealed class CodeSummary
    {
        public long Id { get; set; }

        public string CodeHash { get; set; }

        public DateTimeOffset CreatedUtc { get; set; }

        public string Status { get; set; }

        public string Licensee { get; set; }

        public int ActivationsAllowed { get; set; }

        public int ActivationsUsed { get; set; }

        public int LicenceDays { get; set; }

        public DateTimeOffset? ExpiresUtc { get; set; }

        public DateTimeOffset? FirstActivatedUtc { get; set; }

        public string Source { get; set; }

        public string PayPalEventId { get; set; }

        public string PayPalCaptureId { get; set; }

        /// <summary>
        /// The buyer's address for a PayPal code - and, for a code from
        /// `issue-code`, the `--note`, because that command has always written
        /// its note into this column. Rendered under the right heading for each
        /// source rather than being labelled "buyer email" for a comp that has
        /// no buyer.
        /// </summary>
        public string BuyerEmailOrNote { get; set; }

        public string OriginServerId { get; set; }

        public DateTimeOffset? VoidedUtc { get; set; }

        public string VoidReason { get; set; }

        public bool IsManual => string.Equals(Source, "manual", StringComparison.Ordinal);

        public string Tag => RedemptionCode.LogTag(CodeHash);
    }

    public enum VendorUpsertResult
    {
        Created,
        Updated,
        Unchanged,
        HashConflict,
    }

    public enum VendorAdoptResult
    {
        Adopted,
        AlreadyAdopted,
        NotFound,
        AlreadyManaged,
        RefInUse,
    }

    public enum ReleaseResult
    {
        Released,
        AlreadyReleased,
        NotFound,
    }

    public sealed class VendorActivationRow
    {
        public VendorActivationRow(
            string serverId,
            string pluginVersion,
            DateTimeOffset firstSeenUtc,
            DateTimeOffset lastSeenUtc,
            DateTimeOffset? releasedUtc)
        {
            ServerId = serverId;
            PluginVersion = pluginVersion;
            FirstSeenUtc = firstSeenUtc;
            LastSeenUtc = lastSeenUtc;
            ReleasedUtc = releasedUtc;
        }

        public string ServerId { get; }

        public string PluginVersion { get; }

        public DateTimeOffset FirstSeenUtc { get; }

        public DateTimeOffset LastSeenUtc { get; }

        public DateTimeOffset? ReleasedUtc { get; }
    }

    /// <summary>One server's check-ins on one UTC day, for the vendor API.</summary>
    public sealed class CheckinRow
    {
        public CheckinRow(string serverId, string day, int checks)
        {
            ServerId = serverId;
            Day = day;
            Checks = checks;
        }

        public string ServerId { get; }

        /// <summary>YYYY-MM-DD, UTC.</summary>
        public string Day { get; }

        public int Checks { get; }
    }

    public sealed class VendorLicenceRow
    {
        public VendorLicenceRow(
            string vendorRef,
            string status,
            int seats,
            DateTimeOffset? expiresUtc,
            IReadOnlyList<VendorActivationRow> activations)
        {
            Ref = vendorRef;
            Status = status;
            Seats = seats;
            ExpiresUtc = expiresUtc;
            Activations = activations;
        }

        public string Ref { get; }

        public string Status { get; }

        public int Seats { get; }

        /// <summary>
        /// Null only for an adopted code that was never activated and has not
        /// had its first PUT yet; every code the vendor API created has one.
        /// </summary>
        public DateTimeOffset? ExpiresUtc { get; }

        public IReadOnlyList<VendorActivationRow> Activations { get; }
    }

    /// <summary>
    /// A code the vendor API does not manage, as the portal's import screen
    /// sees it. BuyerEmailOrNote is the raw buyer_email column: for a manual
    /// code that is the `issue-code --note`, not an address - see
    /// <see cref="CodeSummary.BuyerEmailOrNote"/>.
    /// </summary>
    public sealed class UnmanagedCodeRow
    {
        public UnmanagedCodeRow(
            string codeHash,
            string licensee,
            string buyerEmailOrNote,
            int seats,
            string status,
            string source,
            DateTimeOffset createdUtc,
            DateTimeOffset? expiresUtc,
            int licenceDays,
            IReadOnlyList<VendorActivationRow> activations,
            string importRef = null)
        {
            ImportRef = importRef;
            CodeHash = codeHash;
            Licensee = licensee;
            BuyerEmailOrNote = buyerEmailOrNote;
            Seats = seats;
            Status = status;
            Source = source;
            CreatedUtc = createdUtc;
            ExpiresUtc = expiresUtc;
            LicenceDays = licenceDays;
            Activations = activations;
        }

        /// <summary>
        /// Null for a code nobody manages; the ref for one a portal import
        /// adopted (see ListUnmanagedCodes).
        /// </summary>
        public string ImportRef { get; }

        public string CodeHash { get; }

        public string Licensee { get; }

        public string BuyerEmailOrNote { get; }

        public int Seats { get; }

        public string Status { get; }

        public string Source { get; }

        public DateTimeOffset CreatedUtc { get; }

        public DateTimeOffset? ExpiresUtc { get; }

        public int LicenceDays { get; }

        public IReadOnlyList<VendorActivationRow> Activations { get; }

        public bool IsManual => string.Equals(Source, "manual", StringComparison.Ordinal);
    }

    public static class CodeStatus
    {
        public const string Unpaid = "unpaid";
        public const string Active = "active";
        public const string Void = "void";

        /// <summary>
        /// On hold by the vendor, and liftable: nothing activates and every
        /// server on the code is answered "revoked" until it is active again.
        /// Only the vendor API sets it.
        /// </summary>
        public const string Suspended = "suspended";
    }

    public sealed class CodeRow
    {
        public CodeRow(
            long id,
            string status,
            string licensee,
            int activationsAllowed,
            int licenceDays,
            DateTimeOffset? expiresUtc,
            string buyerEmail)
        {
            Id = id;
            Status = status;
            Licensee = licensee;
            ActivationsAllowed = activationsAllowed;
            LicenceDays = licenceDays;
            ExpiresUtc = expiresUtc;
            BuyerEmail = buyerEmail;
        }

        public long Id { get; }

        public string Status { get; }

        public string Licensee { get; }

        public int ActivationsAllowed { get; }

        public int LicenceDays { get; }

        public DateTimeOffset? ExpiresUtc { get; }

        public string BuyerEmail { get; }
    }

    public sealed class ActivationRow
    {
        public ActivationRow(
            string serverId,
            string firstSeenUtc,
            string lastSeenUtc,
            int issueCount,
            string pluginVersion,
            string lastFingerprint)
        {
            ServerId = serverId;
            FirstSeenUtc = firstSeenUtc;
            LastSeenUtc = lastSeenUtc;
            IssueCount = issueCount;
            PluginVersion = pluginVersion;
            LastFingerprint = lastFingerprint;
        }

        public string ServerId { get; }

        public string FirstSeenUtc { get; }

        public string LastSeenUtc { get; }

        public int IssueCount { get; }

        public string PluginVersion { get; }

        public string LastFingerprint { get; }
    }

    public enum ActivationStatus
    {
        UnknownCode,
        NotPaid,
        Void,

        /// <summary>The vendor has the code on hold. Nothing is recorded and no seat is taken.</summary>
        Suspended,
        Exhausted,
        AlreadyActivated,
        NewActivation,

        /// <summary>
        /// The code is active but its expiry has passed (a vendor code whose
        /// paid-until ran out, or a shop code past its licence days). Refused
        /// before a seat is taken or a signing request made.
        /// </summary>
        Expired,

        /// <summary>
        /// The activation is allowed and recorded, and there is no licence to
        /// hand over yet because nothing on this host can sign one. Somebody
        /// with the key has to. See <see cref="LicenceStore.Activate"/>.
        /// </summary>
        AwaitingSignature,
    }

    public sealed class ActivationOutcome
    {
        private ActivationOutcome(
            ActivationStatus status,
            SigningRequestRow request,
            int used,
            int allowed,
            DateTimeOffset? expires,
            bool first)
        {
            Status = status;
            Request = request;
            ActivationsUsed = used;
            ActivationsAllowed = allowed;
            ExpiresUtc = expires;
            IsFirstActivation = first;
        }

        public ActivationStatus Status { get; }

        /// <summary>
        /// The row this activation is answered by, whether or not it has been
        /// signed yet. Null on every refusal.
        /// </summary>
        public SigningRequestRow Request { get; }

        /// <summary>
        /// The licence itself, and ONLY when one has been signed and stored. A
        /// caller that hands out whatever is here cannot hand out a placeholder
        /// by mistake.
        /// </summary>
        public string Licence => Request?.Licence;

        public int ActivationsUsed { get; }

        public int ActivationsAllowed { get; }

        public DateTimeOffset? ExpiresUtc { get; }

        /// <summary>Whether this activation used up one of the code's allowance.</summary>
        public bool IsFirstActivation { get; }

        public static ActivationOutcome Unknown(ActivationStatus status)
        {
            return new ActivationOutcome(status, null, 0, 0, null, false);
        }

        public static ActivationOutcome Refused(ActivationStatus status, int used, int allowed, DateTimeOffset expires)
        {
            return new ActivationOutcome(status, null, used, allowed, expires, false);
        }

        public static ActivationOutcome Waiting(
            SigningRequestRow request,
            int used,
            int allowed,
            DateTimeOffset expires,
            bool first)
        {
            return new ActivationOutcome(ActivationStatus.AwaitingSignature, request, used, allowed, expires, first);
        }

        public static ActivationOutcome Issued(
            ActivationStatus status,
            SigningRequestRow request,
            int used,
            int allowed,
            DateTimeOffset expires)
        {
            if (request?.Licence == null)
            {
                throw new ArgumentException("an issued activation must carry a signed licence", nameof(request));
            }

            return new ActivationOutcome(status, request, used, allowed, expires, status == ActivationStatus.NewActivation);
        }
    }

    /// <summary>A licence this store handed out, found by its fingerprint. See <see cref="LicenceStore.FindHeldLicence"/>.</summary>
    public sealed class HeldLicence
    {
        public HeldLicence(long activationId, long codeId, string licensee, string serverId, DateTimeOffset expiresUtc)
        {
            ActivationId = activationId;
            CodeId = codeId;
            Licensee = licensee;
            ServerId = serverId;
            ExpiresUtc = expiresUtc;
        }

        public long ActivationId { get; }

        public long CodeId { get; }

        /// <summary>The `sub` every licence for this activation carries.</summary>
        public string Licensee { get; }

        /// <summary>The server id exactly as first activated - the `aud` every licence for it carries.</summary>
        public string ServerId { get; }

        public DateTimeOffset ExpiresUtc { get; }
    }

    /// <summary>One row of signing_requests: what has to be signed, and what came back.</summary>
    public sealed class SigningRequestRow
    {
        public SigningRequestRow(
            string requestId,
            long activationId,
            string licensee,
            string serverId,
            string issuedAt,
            string expires,
            string requested,
            string licence,
            string keyId,
            string fingerprint,
            string signed)
        {
            RequestId = requestId;
            ActivationId = activationId;
            Licensee = licensee;
            ServerId = serverId;
            IssuedAt = issuedAt;
            Expires = expires;
            Requested = requested;
            Licence = licence;
            KeyId = keyId;
            Fingerprint = fingerprint;
            Signed = signed;
        }

        public string RequestId { get; }

        public long ActivationId { get; }

        public string Licensee { get; }

        public string ServerId { get; }

        public string IssuedAt { get; }

        public string Expires { get; }

        public string Requested { get; }

        /// <summary>Null until somebody with the key has signed and uploaded it.</summary>
        public string Licence { get; }

        public string KeyId { get; }

        public string Fingerprint { get; }

        public string Signed { get; }

        /// <summary>The shape this row takes in the file the signing machine reads.</summary>
        public SigningRequest ToExchange()
        {
            return new SigningRequest
            {
                RequestId = RequestId,
                Licensee = Licensee,
                ServerId = ServerId,
                IssuedAt = IssuedAt,
                Expires = Expires,
            };
        }
    }

    /// <summary>What happened when a signed licence was uploaded.</summary>
    public enum StoreSignedResult
    {
        /// <summary>The upload names a request this service has never made. Refused.</summary>
        NoSuchRequest = 0,

        /// <summary>Stored, and the customer gets it on their next activation.</summary>
        Stored = 1,

        /// <summary>
        /// This request already holds a DIFFERENT licence. Refused rather than
        /// overwritten: the customer is already using the one that is there.
        /// </summary>
        AlreadySigned = 2,

        /// <summary>
        /// The same licence again - the operator uploaded the same file twice.
        /// Not an error; nothing changed and nothing is broken.
        /// </summary>
        AlreadyTheSame = 3,
    }

    public enum PaymentOutcome
    {
        CodeCreated,
        DuplicateEvent,
        DuplicateCapture,
    }

    public sealed class PaymentRecord
    {
        public PaymentRecord(PaymentOutcome outcome, long codeId)
        {
            Outcome = outcome;
            CodeId = codeId;
        }

        public PaymentOutcome Outcome { get; }

        public long CodeId { get; }
    }
}
