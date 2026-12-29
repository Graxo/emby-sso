using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace Emby.Sso.Protocol
{
    /// <summary>
    /// Where a licence stands with the vendor. Zero refuses, like every other
    /// decision enum here.
    /// </summary>
    internal enum LeaseState
    {
        /// <summary>
        /// The vendor has not been heard to stand behind this licence for
        /// longer than <see cref="LicenceLease.Period"/>. New single sign-ons
        /// stop until the licensing service confirms it again.
        /// </summary>
        Lapsed = 0,

        /// <summary>Confirmed recently. Nothing to do.</summary>
        Current = 1,

        /// <summary>
        /// Still good, but older than <see cref="LicenceLease.RefreshAfter"/>:
        /// the daily check has not been getting through, so the plugin asks
        /// again by itself rather than waiting to lapse.
        /// </summary>
        Aging = 2,

        /// <summary>The vendor's last word about this licence was that it is withdrawn.</summary>
        Withdrawn = 3,

        /// <summary>The vendor's last word was that it is on hold. Lifted by the vendor, not by the operator.</summary>
        Suspended = 4,
    }

    /// <summary>
    /// Whether the vendor still stands behind a licence that is, on its own,
    /// perfectly valid.
    ///
    /// WHY THIS EXISTS. A licence is a signed token good until its own expiry,
    /// up to a year away, and the only way to take it back used to be the daily
    /// check delivering "revoked" - which a server that never asks never hears.
    /// Switching the scheduled task off, firewalling the licensing service or
    /// pointing the service address at nothing was enough to keep a refunded
    /// licence working until its date. So the question is turned around: the
    /// plugin does not wait to be told a licence is withdrawn, it requires
    /// regular proof that it is not.
    ///
    /// THE PROOF IS A SIGNED TOKEN, NOT A DATE IN A FILE. What is kept is the
    /// vendor's own answer from the last check (<c>PluginConfiguration
    /// .LicenceLease</c>), and it is verified here every time with the same
    /// pins as a licence: signature, algorithm, issuer, this server, this
    /// licence. Editing the configuration file cannot extend a lease - only a
    /// token the vendor signed can - and deleting the token only falls back to
    /// the licence's own issue date, which is the oldest proof there is.
    ///
    /// WHAT COUNTS AS PROOF, newest wins:
    ///
    ///   * the licence's own <c>iat</c>. Issuing a licence is the vendor
    ///     standing behind it, so a fresh activation or a renewal starts a full
    ///     period without any second call;
    ///   * a kept status token saying valid, or unknown - which is treated as
    ///     valid everywhere else too, for the reason given on
    ///     <see cref="LicenceStatusOutcome.Unknown"/>.
    ///
    /// A kept token saying revoked or suspended is not proof of anything good,
    /// and it wins over the licence's date: that is the vendor's last word.
    ///
    /// THE VENDOR'S DOWNTIME IS STILL NOT THE CUSTOMER'S OUTAGE - within
    /// reason. A check that fails changes nothing, as before; it now has to
    /// fail every day for <see cref="Period"/> before anybody is refused.
    ///
    /// What a lapse costs is exactly what an expired licence costs and not one
    /// bit more: new single sign-ons stop, open sessions carry on, Emby's own
    /// accounts are untouched. See <see cref="LicenceGate"/>.
    /// </summary>
    internal sealed class LicenceLease
    {
        /// <summary>How long one confirmation is good for.</summary>
        public static readonly TimeSpan Period = TimeSpan.FromDays(30);

        /// <summary>
        /// The age at which the plugin starts asking by itself. The daily task
        /// keeps a healthy server's lease under two days old, so reaching this
        /// means the task is off or failing - with more than three weeks left
        /// to get one answer through.
        /// </summary>
        public static readonly TimeSpan RefreshAfter = TimeSpan.FromDays(7);

        private LicenceLease(LeaseState state, DateTimeOffset? confirmedAt)
        {
            State = state;
            ConfirmedAt = confirmedAt;
        }

        public LeaseState State { get; }

        /// <summary>When the vendor last stood behind this licence. Null when it never demonstrably did.</summary>
        public DateTimeOffset? ConfirmedAt { get; }

        /// <summary>The moment the lease runs out unless it is confirmed again. Null without a confirmation.</summary>
        public DateTimeOffset? ConfirmBefore => ConfirmedAt.HasValue ? ConfirmedAt.Value + Period : (DateTimeOffset?)null;

        /// <summary>The single whitelist: the states in which a valid licence may be used.</summary>
        public static bool Permits(LeaseState state)
        {
            return state == LeaseState.Current || state == LeaseState.Aging;
        }

        /// <summary>
        /// Judges the lease on <paramref name="licence"/>, which the caller has
        /// already validated: <paramref name="licenceIssuedAt"/> is its
        /// <c>iat</c>. <paramref name="keptToken"/> is the last status token
        /// the daily check stored, or empty. Never throws.
        /// </summary>
        public static async Task<LicenceLease> EvaluateAsync(
            string keptToken,
            string licence,
            DateTimeOffset? licenceIssuedAt,
            IReadOnlyList<string> publicKeyJwks,
            string serverId,
            DateTimeOffset now)
        {
            var reading = LicenceStatusReading.None;

            if (!string.IsNullOrWhiteSpace(keptToken) && !string.IsNullOrWhiteSpace(licence))
            {
                try
                {
                    reading = await LicenceStatusCheck.ReadTokenAsync(
                        keptToken.Trim(),
                        publicKeyJwks,
                        serverId,
                        LicenceStatusClient.Fingerprint(licence),
                        now,
                        kept: true).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    reading = LicenceStatusReading.None;
                }
            }

            switch (reading.Outcome)
            {
                case LicenceStatusOutcome.Revoked:
                    return new LicenceLease(LeaseState.Withdrawn, null);

                case LicenceStatusOutcome.Suspended:
                    return new LicenceLease(LeaseState.Suspended, null);
            }

            var confirmedAt = licenceIssuedAt;

            if ((reading.Outcome == LicenceStatusOutcome.Valid || reading.Outcome == LicenceStatusOutcome.Unknown)
                && reading.IssuedAt.HasValue
                && (!confirmedAt.HasValue || reading.IssuedAt.Value > confirmedAt.Value))
            {
                confirmedAt = reading.IssuedAt;
            }

            if (!confirmedAt.HasValue)
            {
                return new LicenceLease(LeaseState.Lapsed, null);
            }

            // A confirmation dated after `now` is this server's clock running
            // behind the vendor's; its age is then negative and it is current.
            var age = now - confirmedAt.Value;

            if (age > Period)
            {
                return new LicenceLease(LeaseState.Lapsed, confirmedAt);
            }

            return new LicenceLease(age > RefreshAfter ? LeaseState.Aging : LeaseState.Current, confirmedAt);
        }
    }
}
