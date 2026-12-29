using System;
using System.Threading.Tasks;
using Emby.Sso.Protocol;
using MediaBrowser.Model.Logging;

namespace Emby.Sso
{
    /// <summary>
    /// The Emby-facing half of the licence check: it fetches the three things
    /// <see cref="LicenceCheck"/> needs - the pasted key, the embedded public
    /// key and this server's id - asks it, writes the answer to the log, and
    /// hands the caller either null (proceed) or the sentence to refuse with.
    ///
    /// WHAT ENFORCEMENT MEANS HERE, and why it stops where it does. This gate is
    /// called at the two doors a new sign-in can come through - the
    /// authentication provider and the browser callback - and nowhere else. That
    /// is not an oversight, it is the whole design:
    ///
    ///   * Emby does not consult this plugin for an access token it has already
    ///     issued, so every session that exists when a licence lapses keeps
    ///     working until it is signed out;
    ///   * a local Emby account is authenticated by Emby's own provider, so an
    ///     administrator can always still reach their own server;
    ///   * nothing here disables the plugin, deletes anything, or touches user
    ///     policies.
    ///
    /// An operator whose licence lapses loses NEW single sign-ons and automatic
    /// account creation. They do not lose their media server. Any future change
    /// that makes a licensing failure more punitive than that is a change away
    /// from the agreed behaviour, not a tightening of it.
    ///
    /// WHAT IS REFUSED, in the order it is tested: a licence that is missing,
    /// forged, expired or for another server (<see cref="LicenceCheck"/>); one
    /// the vendor has suspended or withdrawn; and one the vendor has not
    /// confirmed for 30 days (<see cref="LicenceLease"/>). All of them cost
    /// the same and nothing more.
    ///
    /// The refusal is deliberately legible - see <see cref="SsoErrors
    /// .LicenceInvalid"/>. Every other refusal in this plugin is vague on
    /// purpose; this one is the exception, because the person who can fix it is
    /// the one reading it.
    /// </summary>
    internal static class LicenceGate
    {
        /// <summary>
        /// How often the "expiring soon" warning is repeated. Without a brake it
        /// would be written on every single sign-in, which is how a warning
        /// becomes log noise and stops being read. It is not a suppression: the
        /// first sign-in after a restart always logs it, and so does the first
        /// one every six hours after that.
        /// </summary>
        private static readonly TimeSpan ExpiryWarningInterval = TimeSpan.FromHours(6);

        private static readonly object WarningLock = new object();
        private static DateTimeOffset _lastExpiryWarning = DateTimeOffset.MinValue;

        /// <summary>
        /// Returns null when this server is licensed and may proceed, or the
        /// user-safe sentence to refuse with when it is not. Either way the
        /// specific outcome has already been written to the server log, at Error
        /// for a refusal and at Warn for a licence about to lapse.
        /// </summary>
        public static async Task<string> RefusalAsync(ILogger logger, string door)
        {
            var now = DateTimeOffset.UtcNow;
            var verdict = await SsoRuntime.EvaluateLicenceAsync(now).ConfigureAwait(false);

            // About to refuse for a reason the licensing service could have
            // changed its mind about - a lease that ran out, a hold that may
            // have been lifted, an expired licence that may have been renewed.
            // Ask once before saying no, so that paying or being resumed takes
            // effect at the next sign-in rather than at the next daily check.
            //
            // THIS IS THE ONE NETWORK CALL ON A SIGN-IN PATH, and it is only
            // ever made by a sign-in that was going to be refused anyway. A
            // server whose licence is in order never reaches it.
            if (verdict.WorthAsking)
            {
                await SsoRuntime.RefreshLeaseAsync(RefusalRecheckInterval).ConfigureAwait(false);

                now = DateTimeOffset.UtcNow;
                verdict = await SsoRuntime.EvaluateLicenceAsync(now).ConfigureAwait(false);
            }

            var status = verdict.Status;

            if (!verdict.LicenceValid)
            {
                // Error, and specific. This is the one refusal in the plugin
                // whose cause is not a secret, and an operator who cannot tell
                // it from an ordinary sign-in failure will spend their time
                // debugging the identity provider instead.
                // The server id is in the message on purpose. A licence names one
                // server, so it is the first thing whoever issues licences will
                // ask for, and somebody who has just installed the plugin and
                // been refused should not have to go and find it. It is not a
                // secret: Emby writes it to this same log at every startup.
                logger.Error(
                    "SSO refused at {0}: the plugin licence is not valid ({1}). {2}. "
                    + "This server's id is {3} - a licence has to be issued for it. "
                    + "Existing sessions are unaffected and Emby's own accounts still sign in normally.",
                    door,
                    status.Outcome,
                    LogSafeText.Flatten(status.Detail),
                    LogSafeText.Flatten(SsoRuntime.ServerId));

                return SsoErrors.LicenceInvalid;
            }

            // The licence is well-formed and in date from here on; what follows
            // is the vendor's word about it. A withdrawn licence is still a
            // perfectly valid token - the signature and the expiry say nothing
            // about a refund.
            //
            // Each of these behaves exactly like an expired licence and not one
            // bit more: new single sign-ons stop, sessions already open carry
            // on, and Emby's own accounts are untouched. Nothing is disabled or
            // deleted.
            if (verdict.Suspended)
            {
                logger.Error(
                    "SSO refused at {0}: this server's licence has been SUSPENDED by the vendor. "
                    + "This server's id is {1}. Nothing needs reinstalling or re-activating: when the vendor "
                    + "lifts the suspension, single sign-on resumes by itself at the next sign-in. Existing "
                    + "sessions are unaffected and Emby's own accounts still sign in normally. Contact the vendor.",
                    door,
                    LogSafeText.Flatten(SsoRuntime.ServerId));

                return SsoErrors.LicenceInvalid;
            }

            if (verdict.Withdrawn)
            {
                logger.Error(
                    "SSO refused at {0}: this server's licence has been withdrawn by the vendor. "
                    + "This server's id is {1}. Existing sessions are unaffected and Emby's own accounts still "
                    + "sign in normally. If this is unexpected, contact the vendor - a refund or a chargeback is "
                    + "the usual reason.",
                    door,
                    LogSafeText.Flatten(SsoRuntime.ServerId));

                return SsoErrors.LicenceInvalid;
            }

            if (verdict.Lapsed)
            {
                logger.Error(
                    "SSO refused at {0}: the licensing service has not confirmed this server's licence for more "
                    + "than {1} days (last confirmed {2}), and it could not be reached just now either. The "
                    + "licence itself is fine. Make sure this server can reach the licensing service over HTTPS "
                    + "- single sign-on resumes by itself at the first sign-in after it can. This server's id is "
                    + "{3}. Existing sessions are unaffected and Emby's own accounts still sign in normally.",
                    door,
                    (int)LicenceLease.Period.TotalDays,
                    verdict.Lease.ConfirmedAt.HasValue ? Day(verdict.Lease.ConfirmedAt.Value) : "never",
                    LogSafeText.Flatten(SsoRuntime.ServerId));

                return SsoErrors.LicenceInvalid;
            }

            if (verdict.Lease.State == LeaseState.Aging)
            {
                // The daily task is off or not getting through. Ask from here,
                // in the background and at most hourly, so a server whose
                // operator never looks at the task list still renews its lease
                // weeks before it runs out. Not awaited: this sign-in is
                // admitted on the lease it has.
                _ = SsoRuntime.RefreshLeaseAsync(AgingRecheckInterval);

                WarnAboutLease(logger, verdict.Lease, now);
            }

            if (status.Outcome == LicenceOutcome.ExpiringSoon)
            {
                WarnAboutExpiry(logger, status, now);
            }

            return null;
        }

        /// <summary>
        /// How often a sign-in that is about to be refused may ask the
        /// licensing service first. Short enough that a lifted suspension is
        /// felt within minutes, long enough that an unreachable service costs
        /// one sign-in in five minutes its timeout and the rest nothing.
        /// </summary>
        private static readonly TimeSpan RefusalRecheckInterval = TimeSpan.FromMinutes(5);

        /// <summary>How often an ageing lease is re-asked in the background.</summary>
        private static readonly TimeSpan AgingRecheckInterval = TimeSpan.FromHours(1);

        private static DateTimeOffset _lastLeaseWarning = DateTimeOffset.MinValue;

        private static void WarnAboutLease(ILogger logger, LicenceLease lease, DateTimeOffset now)
        {
            lock (WarningLock)
            {
                if (now - _lastLeaseWarning < ExpiryWarningInterval)
                {
                    return;
                }

                _lastLeaseWarning = now;
            }

            logger.Warn(
                "SSO plugin licence was last confirmed by the licensing service on {0} and has to be confirmed "
                + "again before {1}. The daily check is not getting through: see that the scheduled task "
                + "'Check the SSO plugin licence and for updates' runs and that this server can reach the "
                + "licensing service. If it is not confirmed by then, NEW single sign-ons stop until it is.",
                Day(lease.ConfirmedAt.Value),
                Day(lease.ConfirmBefore.Value));
        }

        private static string Day(DateTimeOffset value)
        {
            return value.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        }

        private static void WarnAboutExpiry(ILogger logger, LicenceStatus status, DateTimeOffset now)
        {
            lock (WarningLock)
            {
                if (now - _lastExpiryWarning < ExpiryWarningInterval)
                {
                    return;
                }

                _lastExpiryWarning = now;
            }

            var days = status.ExpiresAt.HasValue
                ? Math.Max(0, (int)Math.Floor((status.ExpiresAt.Value - now).TotalDays))
                : 0;

            logger.Warn(
                "SSO plugin licence expires in {0} day(s) ({1}). When it does, NEW single sign-ons and "
                + "automatic account creation stop; sessions that are already signed in keep working, and "
                + "Emby's own local accounts are unaffected. Renew before then.",
                days,
                LogSafeText.Flatten(status.Detail));
        }
    }
}
