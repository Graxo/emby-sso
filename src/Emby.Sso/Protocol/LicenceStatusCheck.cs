using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Emby.Sso.Protocol
{
    /// <summary>
    /// What the daily licence check decided. Zero is "nothing changes", like
    /// every other decision enum here - but note that here the fail-safe
    /// direction is to KEEP WORKING, which is the opposite of the licence check
    /// itself and is deliberate.
    /// </summary>
    internal enum LicenceStatusOutcome
    {
        /// <summary>
        /// No usable answer: unreachable, unreadable, unsigned, for a different
        /// server, stale, or a status this build does not recognise. THE PLUGIN
        /// CHANGES NOTHING. See <see cref="LicenceStatusCheck"/>.
        /// </summary>
        NoAnswer = 0,

        /// <summary>The vendor says this licence is good.</summary>
        Valid = 1,

        /// <summary>
        /// The vendor has withdrawn this licence. New single sign-ons stop;
        /// sessions already open keep working and Emby's own accounts are
        /// untouched, exactly as for an expired licence.
        /// </summary>
        Revoked = 2,

        /// <summary>
        /// The vendor does not recognise this licence. TREATED AS VALID. A
        /// restored backup or a rebuilt store looks exactly like this, and a
        /// forged licence would have failed its signature check long before
        /// reaching here.
        /// </summary>
        Unknown = 3,

        /// <summary>
        /// The vendor has put this licence on hold. It stops new single
        /// sign-ons exactly as <see cref="Revoked"/> does; the difference is
        /// only in what the operator is told, because a hold is lifted by the
        /// vendor and the licence then works again as it is.
        /// </summary>
        Suspended = 4,
    }

    /// <summary>
    /// One verified status token: what it says and when the vendor signed it.
    /// <see cref="IssuedAt"/> is set only when <see cref="Outcome"/> is not
    /// <see cref="LicenceStatusOutcome.NoAnswer"/>.
    /// </summary>
    internal sealed class LicenceStatusReading
    {
        public static readonly LicenceStatusReading None = new LicenceStatusReading(LicenceStatusOutcome.NoAnswer, null);

        public LicenceStatusReading(LicenceStatusOutcome outcome, DateTimeOffset? issuedAt)
        {
            Outcome = outcome;
            IssuedAt = outcome == LicenceStatusOutcome.NoAnswer ? null : issuedAt;
        }

        public LicenceStatusOutcome Outcome { get; }

        public DateTimeOffset? IssuedAt { get; }
    }

    /// <summary>
    /// The outcome of the daily check plus the renewed licence the vendor may
    /// have handed back with it. <see cref="RenewedLicence"/> is set ONLY on
    /// <see cref="LicenceStatusOutcome.Valid"/>, and is still unchecked data -
    /// see <see cref="LicenceRenewal"/>.
    /// </summary>
    internal sealed class LicenceStatusAnswer
    {
        /// <summary>A fresh instance each time: <see cref="Renewal"/> is settable, so none is shared.</summary>
        public static LicenceStatusAnswer NoAnswer => new LicenceStatusAnswer(LicenceStatusOutcome.NoAnswer, null);

        public LicenceStatusAnswer(LicenceStatusOutcome outcome, string renewedLicence, string token = null)
        {
            Outcome = outcome;
            RenewedLicence = outcome == LicenceStatusOutcome.Valid ? renewedLicence : null;
            Token = outcome == LicenceStatusOutcome.NoAnswer ? null : token;
        }

        public LicenceStatusOutcome Outcome { get; }

        /// <summary>
        /// The signed token itself, and only when it verified. It is what the
        /// plugin keeps as its proof of the vendor's last word - see
        /// <see cref="LicenceLease"/>.
        /// </summary>
        public string Token { get; }

        public string RenewedLicence { get; }

        /// <summary>
        /// What was decided about <see cref="RenewedLicence"/>, set by the
        /// caller that checked it. Null when none was offered.
        /// </summary>
        public LicenceRenewal Renewal { get; set; }
    }

    /// <summary>
    /// Reads the vendor's signed answer to "is this licence still good?".
    ///
    /// THE WHOLE POINT IS THAT IT FAILS OPEN. This runs once a day, over the
    /// network, and the only thing it can do is take a working server's single
    /// sign-on away. So every way it can go wrong - no network, a proxy in the
    /// way, a truncated body, a token signed by nobody, an answer about a
    /// different server, an answer from last month, a status word this build has
    /// never heard of - is <see cref="LicenceStatusOutcome.NoAnswer"/>, and
    /// nothing changes.
    ///
    /// Only one thing turns a working server off: a CURRENT, CORRECTLY SIGNED
    /// token, naming THIS server and THIS licence, that says revoked. Anything
    /// less and the customer carries on. That asymmetry is not laziness - the
    /// vendor's server being unreachable must never become the customer's
    /// outage, and a hostile network must not be able to disable somebody's
    /// plugin by dropping packets.
    ///
    /// It is verified with the same pins as a licence: one algorithm, signed
    /// tokens only, issuer and audience enforced. A token that verifies is one
    /// the vendor signed, for this server, about this licence, recently.
    /// </summary>
    internal static class LicenceStatusCheck
    {
        /// <summary>Distinct from a licence's issuer, so neither can be read as the other.</summary>
        public const string Issuer = "urn:emby-sso:licence-status";

        public const string StatusClaim = "status";

        /// <summary>
        /// Beside a "revoked" status: the value "suspended" says it is a hold.
        /// Must match <c>Emby.Sso.Licensing.LicenceStatusToken.HoldClaim</c>.
        /// </summary>
        public const string HoldClaim = "hold";

        public const string HoldSuspended = "suspended";

        /// <summary>See LicenceCheck: one element, never empty, never HMAC.</summary>
        private static readonly string[] AllowedAlgorithms = { SecurityAlgorithms.RsaSha256 };

        private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(2);

        /// <summary>
        /// Reads one answer. <paramref name="fingerprint"/> is the SHA-256 of
        /// the licence this server is asking about; a token about any other
        /// licence is not an answer to this question.
        /// </summary>
        public static async Task<LicenceStatusOutcome> ReadAsync(
            string token,
            IReadOnlyList<string> publicKeyJwks,
            string serverId,
            string fingerprint,
            DateTimeOffset now)
        {
            var reading = await ReadTokenAsync(token, publicKeyJwks, serverId, fingerprint, now, kept: false)
                .ConfigureAwait(false);

            return reading.Outcome;
        }

        /// <summary>
        /// Reads one token, fresh off the wire or <paramref name="kept"/> from
        /// an earlier check.
        ///
        /// THE ONLY DIFFERENCE IS THE TOKEN'S OWN EXPIRY. A token arriving from
        /// the network must be current, so that an answer from before a
        /// withdrawal cannot be replayed after it. A kept token is by
        /// definition older than that - it is yesterday's answer, held as proof
        /// of when the vendor last spoke - so its <c>exp</c> is not asked, and
        /// what it is worth is decided from its <c>iat</c> by
        /// <see cref="LicenceLease"/>. Signature, algorithm, issuer, server and
        /// licence are checked identically both ways.
        /// </summary>
        public static async Task<LicenceStatusReading> ReadTokenAsync(
            string token,
            IReadOnlyList<string> publicKeyJwks,
            string serverId,
            string fingerprint,
            DateTimeOffset now,
            bool kept)
        {
            if (string.IsNullOrWhiteSpace(token)
                || string.IsNullOrWhiteSpace(serverId)
                || string.IsNullOrWhiteSpace(fingerprint))
            {
                return LicenceStatusReading.None;
            }

            IReadOnlyList<SecurityKey> keys;

            try
            {
                keys = LicenceCheck.ReadTrustedKeys(publicKeyJwks);
            }
            catch (Exception)
            {
                return LicenceStatusReading.None;
            }

            var parameters = new TokenValidationParameters
            {
                IssuerSigningKeys = keys,
                TryAllIssuerSigningKeys = true,

                ValidIssuer = Issuer,
                ValidateIssuer = true,

                // Bound to this server, so an answer collected from one cannot
                // be replayed at another.
                ValidAudience = serverId.Trim(),
                ValidateAudience = true,

                ValidateIssuerSigningKey = true,
                ValidAlgorithms = AllowedAlgorithms,
                RequireSignedTokens = true,

                // Bound to a moment, so an answer from before a revocation
                // cannot be replayed after it. This is the one place a lifetime
                // check is load-bearing rather than informational.
                ValidateLifetime = true,
                RequireExpirationTime = true,
                ClockSkew = ClockSkew,
                LifetimeValidator = (notBefore, expires, _, __) =>
                {
                    if (!expires.HasValue)
                    {
                        return false;
                    }

                    if (kept)
                    {
                        return true;
                    }

                    if (notBefore.HasValue && ToOffset(notBefore.Value) > now + ClockSkew)
                    {
                        return false;
                    }

                    return ToOffset(expires.Value) >= now - ClockSkew;
                },
            };

            TokenValidationResult result;

            try
            {
                result = await new JsonWebTokenHandler().ValidateTokenAsync(token, parameters).ConfigureAwait(false);
            }
            catch (Exception)
            {
                return LicenceStatusReading.None;
            }

            if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt)
            {
                return LicenceStatusReading.None;
            }

            // About THIS licence. Without this, a signed answer about any licence
            // the vendor ever issued would apply to this one.
            if (!string.Equals(jwt.Subject, fingerprint, StringComparison.OrdinalIgnoreCase))
            {
                return LicenceStatusReading.None;
            }

            if (!jwt.TryGetClaim(StatusClaim, out var claim))
            {
                return LicenceStatusReading.None;
            }

            // The moment the vendor signed it, which is what a lease is counted
            // from. A token without one did not come from the licensing service.
            if (!jwt.TryGetClaim(JwtRegisteredClaimNames.Iat, out _))
            {
                return LicenceStatusReading.None;
            }

            var issuedAt = ToOffset(jwt.IssuedAt);

            // A REFUSING default: a status word this build has never heard of
            // must not be able to do anything, in either direction.
            switch (claim.Value)
            {
                case "valid":
                    return new LicenceStatusReading(LicenceStatusOutcome.Valid, issuedAt);

                case "revoked":
                    // Either way it stops sign-ins. The hold claim only chooses
                    // the sentence, so a value this build does not know reads
                    // as a plain withdrawal.
                    return new LicenceStatusReading(
                        jwt.TryGetClaim(HoldClaim, out var hold)
                            && string.Equals(hold.Value, HoldSuspended, StringComparison.Ordinal)
                            ? LicenceStatusOutcome.Suspended
                            : LicenceStatusOutcome.Revoked,
                        issuedAt);

                case "unknown":
                    return new LicenceStatusReading(LicenceStatusOutcome.Unknown, issuedAt);

                default:
                    return LicenceStatusReading.None;
            }
        }

        /// <summary>
        /// The single whitelist. Written as an explicit test against the one
        /// member that stops a sign-in, so that adding a member to
        /// <see cref="LicenceStatusOutcome"/> cannot accidentally disable
        /// anybody's server.
        /// </summary>
        public static bool StopsSignIns(LicenceStatusOutcome outcome)
        {
            return outcome == LicenceStatusOutcome.Revoked || outcome == LicenceStatusOutcome.Suspended;
        }

        private static DateTimeOffset ToOffset(DateTime value)
        {
            return new DateTimeOffset(DateTime.SpecifyKind(value, DateTimeKind.Utc));
        }
    }
}
