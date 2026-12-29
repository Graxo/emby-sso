using System;

namespace Emby.Sso.Protocol
{
    /// <summary>
    /// The licence check and the lease check together, as the one answer the
    /// sign-in gate and the configuration page both read.
    /// </summary>
    internal sealed class LicenceVerdict
    {
        public LicenceVerdict(LicenceStatus status, LicenceLease lease, bool revokedFlag)
        {
            Status = status ?? throw new ArgumentNullException(nameof(status));
            Lease = lease;
            RevokedFlag = revokedFlag;
        }

        /// <summary>The licence on its own: signature, server, dates.</summary>
        public LicenceStatus Status { get; }

        /// <summary>Null when the licence itself does not permit, in which case there is no lease to speak of.</summary>
        public LicenceLease Lease { get; }

        /// <summary>
        /// <c>PluginConfiguration.LicenceRevoked</c>, which builds before the
        /// lease existed set and which is still honoured, so that upgrading a
        /// server whose licence was withdrawn does not switch it back on.
        /// </summary>
        public bool RevokedFlag { get; }

        public bool LicenceValid => LicenceCheck.Permits(Status.Outcome);

        /// <summary>The vendor's last word was a withdrawal or a hold.</summary>
        public bool Withdrawn => LicenceValid
            && (RevokedFlag || Lease.State == LeaseState.Withdrawn || Lease.State == LeaseState.Suspended);

        public bool Suspended => LicenceValid && Lease.State == LeaseState.Suspended;

        /// <summary>A good licence nobody has confirmed for too long.</summary>
        public bool Lapsed => LicenceValid && !Withdrawn && Lease.State == LeaseState.Lapsed;

        /// <summary>The single test: may this server sign somebody in.</summary>
        public bool Admits => LicenceValid && !RevokedFlag && LicenceLease.Permits(Lease.State);

        /// <summary>
        /// Whether asking the licensing service now could change the answer:
        /// every refusal that is about the vendor's word rather than the
        /// licence's own signature, plus an expired licence, which a renewal
        /// handed back by that same call replaces.
        /// </summary>
        public bool WorthAsking => (LicenceValid && !Admits) || Status.Outcome == LicenceOutcome.Expired;
    }
}
