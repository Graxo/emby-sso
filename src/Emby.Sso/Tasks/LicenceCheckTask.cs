using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Emby.Sso.Protocol;
using MediaBrowser.Model.Logging;
using MediaBrowser.Model.Tasks;

namespace Emby.Sso.Tasks
{
    /// <summary>
    /// Asks the vendor once a day whether this server's licence is still good,
    /// and whether there is a newer plugin release.
    ///
    /// A SCHEDULED TASK RATHER THAN A TIMER, deliberately. It appears in
    /// Dashboard -> Scheduled Tasks, where an operator can see when it last ran,
    /// run it themselves, change when it runs, or switch it off entirely. A
    /// plugin that phones home should do so somewhere the person running the
    /// server can watch it and stop it - not from a background thread nobody can
    /// see.
    ///
    /// WHAT IT CAN AND CANNOT DO. It stores the vendor's signed answer: a
    /// confirmation, which keeps the licence's 30-day lease fresh, or a
    /// withdrawal or suspension naming this server and this licence, which
    /// stops NEW single sign-ons. It cannot do anything on a network failure,
    /// an unsigned answer, an answer about another server or a stale one. See
    /// Protocol.LicenceStatusCheck, where every one of those is a test.
    ///
    /// Turning this task off no longer keeps a withdrawal from arriving, and
    /// it does not strand an honest server either: a lease older than a week
    /// makes the sign-in gate ask for itself (Protocol.LicenceLease). A server
    /// with no route to the licensing service at all stops new single
    /// sign-ons 30 days after its last confirmation. That is a decision the
    /// vendor made deliberately, replacing the earlier "an offline server is
    /// supported" - the task is still the visible, schedulable place the call
    /// normally happens.
    /// </summary>
    public class LicenceCheckTask : IScheduledTask
    {
        private readonly ILogger _logger;

        public LicenceCheckTask(ILogManager logManager)
        {
            _logger = logManager.GetLogger("AuthentikSso");
        }

        public string Name => "Check the SSO plugin licence and for updates";

        public string Key => "AuthentikSsoLicenceCheck";

        public string Description =>
            "Asks the licensing service once a day whether this server's licence is still valid, and whether a "
            + "newer version of the plugin has been published. If it cannot be reached, nothing changes that "
            + "day; a licence has to be confirmed at least once every 30 days, or new single sign-ons stop "
            + "until it is. "
            + "NOTHING IS EVER INSTALLED BY THIS TASK - an update is only installed when an administrator presses "
            + "the button on the plugin's configuration page.";

        public string Category => "Authentik SSO";

        /// <summary>
        /// Once a day, at an hour chosen from this server's own id rather than a
        /// fixed one.
        ///
        /// If every installation asked at midnight, the vendor's service would
        /// take every check it ever receives inside one minute - which is a
        /// self-inflicted denial of service that grows with the customer list.
        /// Deriving the hour from the server id spreads them across the day and
        /// keeps each server's own time stable, so an operator watching the task
        /// list sees it run at the same time every day.
        /// </summary>
        public IEnumerable<TaskTriggerInfo> GetDefaultTriggers()
        {
            var serverId = SsoRuntime.ServerId ?? string.Empty;
            var spread = 0;

            foreach (var c in serverId)
            {
                spread = ((spread * 31) + c) & 0x7FFFFFF;
            }

            var hour = spread % 24;
            var minute = spread % 60;

            return new[]
            {
                new TaskTriggerInfo
                {
                    Type = "DailyTrigger",
                    TimeOfDayTicks = TimeSpan.FromHours(hour).Add(TimeSpan.FromMinutes(minute)).Ticks,
                },
            };
        }

        public async Task Execute(CancellationToken cancellationToken, IProgress<double> progress)
        {
            progress?.Report(0);

            LicenceStatusAnswer answer;

            try
            {
                answer = await SsoRuntime.CheckLicenceStatusAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                // A scheduled task that throws is shown as failed, in red, on
                // somebody's dashboard - for a check whose whole contract is
                // that failing changes nothing. The exception TYPE only, for the
                // same reason as everywhere else in this plugin.
                _logger.Warn(
                    "SSO licence check could not be completed ({0}). Nothing has changed and sign-ins are "
                    + "unaffected; it will try again tomorrow.",
                    ex.GetType().Name);

                progress?.Report(100);

                return;
            }

            switch (answer.Outcome)
            {
                case LicenceStatusOutcome.Revoked:
                    _logger.Error(
                        "SSO licence check: the vendor has WITHDRAWN this server's licence. New single sign-ons "
                        + "will be refused; sessions already open keep working and Emby's own accounts are "
                        + "unaffected. If this is unexpected, contact the vendor.");

                    break;

                case LicenceStatusOutcome.Suspended:
                    _logger.Error(
                        "SSO licence check: the vendor has SUSPENDED this server's licence. New single sign-ons "
                        + "will be refused until the suspension is lifted, and resume by themselves when it is; "
                        + "sessions already open keep working and Emby's own accounts are unaffected. Contact "
                        + "the vendor.");

                    break;

                case LicenceStatusOutcome.Valid:
                    _logger.Info("SSO licence check: the licence is still valid.");

                    break;

                case LicenceStatusOutcome.Unknown:
                    // Worth a line, because it is the one answer that means the
                    // vendor's records and this server disagree - a restored
                    // backup, or a store rebuilt without this activation in it.
                    _logger.Info(
                        "SSO licence check: the licensing service does not recognise this licence. Treated as "
                        + "valid and nothing has changed, but the vendor may want to know.");

                    break;

                default:
                    // Info, not Debug, now that going without an answer for 30
                    // days has a consequence: an operator reading the log
                    // should be able to see it was not getting through.
                    _logger.Info(
                        "SSO licence check: no usable answer from the licensing service. Nothing has changed; it "
                        + "will try again tomorrow. The licence has to be confirmed at least every 30 days.");

                    break;
            }

            if (answer.Renewal != null)
            {
                if (answer.Renewal.Accepted)
                {
                    _logger.Info(
                        "SSO licence renewed until {0}.",
                        answer.Renewal.ExpiresAt.Value.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture));
                }
                else
                {
                    _logger.Warn(
                        "SSO licence check: the vendor offered a renewed licence but it was not used ({0}). The "
                        + "licence this server holds is unchanged.",
                        answer.Renewal.Reason);
                }
            }

            progress?.Report(50);

            // The update check. Deliberately only a CHECK: it fetches the
            // vendor's signed manifest so the configuration page can offer an
            // update, and installs nothing. Code arriving on somebody's server
            // unattended, overnight, is not a thing this plugin does - an
            // administrator presses a button, or nothing happens.
            try
            {
                var release = await SsoRuntime.FindUpdateAsync(cancellationToken).ConfigureAwait(false);

                if (release != null)
                {
                    _logger.Info(
                        "SSO update check: version {0} is available. Install it from Dashboard -> Plugins -> "
                        + "Authentik SSO when convenient; nothing has been downloaded or changed.",
                        Protocol.LogSafeText.Flatten(release.VersionText));
                }
            }
            catch (Exception ex)
            {
                _logger.Debug(
                    "SSO update check: no usable answer ({0}). Nothing has changed.",
                    ex.GetType().Name);
            }

            progress?.Report(100);
        }
    }
}
