using System;
using System.Threading.Tasks;
using Emby.Sso.Protocol;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Emby.Sso.Tests
{
    /// <summary>
    /// The lease: a valid licence also has to have been confirmed by the vendor
    /// within the last 30 days.
    ///
    /// Two directions are tested, and they pull against each other on purpose.
    /// Nothing but the vendor's own signature may extend a lease - not a
    /// stranger's token, not another server's, not another licence's, not a
    /// deleted or garbled one. And nothing but the vendor's own signature, or
    /// thirty days of silence, may end one.
    /// </summary>
    public class LicenceLeaseTests
    {
        private const string ServerId = "c5bc6e91458540caa295c4efdda1a58a";
        private const string OtherServer = "0b3d0f8fd4d9412e9c4e5ba0d09a3f77";

        private readonly LicenceFactory _vendor = new LicenceFactory();
        private readonly DateTimeOffset _now = new DateTimeOffset(2026, 9, 2, 12, 0, 0, TimeSpan.Zero);

        [Fact]
        public async Task A_new_licence_is_current_on_its_own_issue_date_with_no_token_at_all()
        {
            // Issuing a licence is the vendor standing behind it. An activation
            // must not need a second call before anybody can sign in.
            var licence = Licence(issuedDaysAgo: 0);
            var lease = await Lease(null, licence, issuedDaysAgo: 0);

            Assert.Equal(LeaseState.Current, lease.State);
            Assert.Equal(_now, lease.ConfirmedAt);
            Assert.Equal(_now.AddDays(30), lease.ConfirmBefore);
            Assert.True(LicenceLease.Permits(lease.State));
        }

        [Fact]
        public async Task An_old_licence_nobody_has_confirmed_is_lapsed()
        {
            // The whole point: blocking the daily check no longer keeps a
            // licence alive until its own expiry.
            var licence = Licence(issuedDaysAgo: 200);
            var lease = await Lease(null, licence, issuedDaysAgo: 200);

            Assert.Equal(LeaseState.Lapsed, lease.State);
            Assert.False(LicenceLease.Permits(lease.State));
        }

        // The expected state is named as a string because xunit theory
        // methods must be public and LeaseState is internal.
        [Theory]
        [InlineData(0, "Current")]
        [InlineData(7, "Current")]
        [InlineData(8, "Aging")]
        [InlineData(30, "Aging")]
        [InlineData(31, "Lapsed")]
        public async Task A_confirmation_is_good_for_thirty_days_and_asks_again_after_seven(int daysAgo, string expected)
        {
            var licence = Licence(issuedDaysAgo: 200);
            var lease = await Lease(Token("valid", licence, daysAgo), licence, issuedDaysAgo: 200);

            Assert.Equal(expected, lease.State.ToString());
            Assert.Equal(_now.AddDays(-daysAgo), lease.ConfirmedAt);
        }

        [Fact]
        public async Task A_kept_confirmation_counts_long_after_its_own_two_day_expiry()
        {
            // The token's exp is about replay on the wire. Kept, it is proof of
            // when the vendor spoke, and it is the lease that ages it.
            var licence = Licence(issuedDaysAgo: 200);
            var token = Token("valid", licence, daysAgo: 20);

            Assert.Equal(
                LicenceStatusOutcome.NoAnswer,
                await LicenceStatusCheck.ReadAsync(token, Keys(), ServerId, LicenceStatusClient.Fingerprint(licence), _now));

            Assert.Equal(LeaseState.Aging, (await Lease(token, licence, issuedDaysAgo: 200)).State);
        }

        [Fact]
        public async Task An_unknown_answer_confirms_like_a_valid_one()
        {
            var licence = Licence(issuedDaysAgo: 200);

            Assert.Equal(LeaseState.Current, (await Lease(Token("unknown", licence, 1), licence, 200)).State);
        }

        [Fact]
        public async Task The_newer_of_the_licence_and_the_confirmation_wins()
        {
            // A renewed licence with last month's token beside it is covered by
            // the licence's own date, not dragged back by the token.
            var licence = Licence(issuedDaysAgo: 2);
            var lease = await Lease(Token("valid", licence, 25), licence, issuedDaysAgo: 2);

            Assert.Equal(LeaseState.Current, lease.State);
            Assert.Equal(_now.AddDays(-2), lease.ConfirmedAt);
        }

        [Fact]
        public async Task A_kept_withdrawal_refuses_however_new_the_licence_is()
        {
            var licence = Licence(issuedDaysAgo: 1);
            var lease = await Lease(Token("revoked", licence, 0), licence, issuedDaysAgo: 1);

            Assert.Equal(LeaseState.Withdrawn, lease.State);
            Assert.False(LicenceLease.Permits(lease.State));
        }

        [Fact]
        public async Task A_kept_withdrawal_does_not_wear_off()
        {
            var licence = Licence(issuedDaysAgo: 300);

            Assert.Equal(LeaseState.Withdrawn, (await Lease(Token("revoked", licence, 250), licence, 300)).State);
        }

        [Fact]
        public async Task A_suspension_is_told_apart_from_a_withdrawal_and_refuses_the_same()
        {
            var licence = Licence(issuedDaysAgo: 1);
            var lease = await Lease(Token("revoked", licence, 0, hold: "suspended"), licence, issuedDaysAgo: 1);

            Assert.Equal(LeaseState.Suspended, lease.State);
            Assert.False(LicenceLease.Permits(lease.State));
        }

        [Fact]
        public async Task A_hold_this_build_has_never_heard_of_is_a_plain_withdrawal()
        {
            var licence = Licence(issuedDaysAgo: 1);

            Assert.Equal(
                LeaseState.Withdrawn,
                (await Lease(Token("revoked", licence, 0, hold: "something-new"), licence, 1)).State);
        }

        [Fact]
        public async Task A_hold_cannot_turn_a_valid_answer_into_a_refusal()
        {
            var licence = Licence(issuedDaysAgo: 200);

            Assert.Equal(
                LeaseState.Current,
                (await Lease(Token("valid", licence, 0, hold: "suspended"), licence, 200)).State);
        }

        [Fact]
        public async Task A_confirmation_signed_by_a_stranger_extends_nothing()
        {
            // Anyone can write a token. Only the vendor's key makes it proof.
            var licence = Licence(issuedDaysAgo: 200);
            var forged = Token("valid", licence, 0, signer: new LicenceFactory());

            Assert.Equal(LeaseState.Lapsed, (await Lease(forged, licence, 200)).State);
        }

        [Fact]
        public async Task A_withdrawal_signed_by_a_stranger_withdraws_nothing()
        {
            var licence = Licence(issuedDaysAgo: 1);
            var forged = Token("revoked", licence, 0, signer: new LicenceFactory());

            Assert.Equal(LeaseState.Current, (await Lease(forged, licence, 1)).State);
        }

        [Fact]
        public async Task A_confirmation_for_another_server_extends_nothing()
        {
            var licence = Licence(issuedDaysAgo: 200);
            var elsewhere = Token("valid", licence, 0, audience: OtherServer);

            Assert.Equal(LeaseState.Lapsed, (await Lease(elsewhere, licence, 200)).State);
        }

        [Fact]
        public async Task A_confirmation_of_another_licence_extends_nothing()
        {
            // The move this stops: keep the token from a licence that is still
            // good and put it beside one that has been withdrawn.
            var held = Licence(issuedDaysAgo: 200);
            var other = _vendor.Issue(licensee: "Somebody Else", issuedAt: _now.AddDays(-3).UtcDateTime);

            Assert.Equal(LeaseState.Lapsed, (await Lease(Token("valid", other, 0), held, 200)).State);
        }

        [Fact]
        public async Task A_withdrawal_of_another_licence_does_not_touch_this_one()
        {
            var held = Licence(issuedDaysAgo: 1);
            var other = _vendor.Issue(licensee: "Somebody Else", issuedAt: _now.AddDays(-3).UtcDateTime);

            Assert.Equal(LeaseState.Current, (await Lease(Token("revoked", other, 0), held, 1)).State);
        }

        [Theory]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("not-a-token")]
        [InlineData("a.b.c")]
        public async Task Anything_that_is_not_a_token_falls_back_to_the_licence_date(string kept)
        {
            var old = Licence(issuedDaysAgo: 200);
            var fresh = Licence(issuedDaysAgo: 3);

            Assert.Equal(LeaseState.Lapsed, (await Lease(kept, old, 200)).State);
            Assert.Equal(LeaseState.Current, (await Lease(kept, fresh, 3)).State);
        }

        [Fact]
        public async Task A_status_word_this_build_does_not_know_neither_extends_nor_withdraws()
        {
            var old = Licence(issuedDaysAgo: 200);
            var fresh = Licence(issuedDaysAgo: 3);

            Assert.Equal(LeaseState.Lapsed, (await Lease(Token("splendid", old, 0), old, 200)).State);
            Assert.Equal(LeaseState.Current, (await Lease(Token("splendid", fresh, 0), fresh, 3)).State);
        }

        [Fact]
        public async Task With_no_licence_date_and_no_confirmation_there_is_no_lease()
        {
            var licence = Licence(issuedDaysAgo: 0);

            var lease = await LicenceLease.EvaluateAsync(null, licence, null, Keys(), ServerId, _now);

            Assert.Equal(LeaseState.Lapsed, lease.State);
            Assert.Null(lease.ConfirmBefore);
        }

        [Fact]
        public async Task A_confirmation_dated_ahead_of_this_servers_clock_is_current()
        {
            // The vendor's clock and this server's are not the same clock. A
            // server running a few hours behind must not be refused for it.
            var licence = Licence(issuedDaysAgo: 200);

            Assert.Equal(LeaseState.Current, (await Lease(Token("valid", licence, daysAgo: -1), licence, 200)).State);
        }

        [Fact]
        public async Task Only_revoked_and_suspended_stop_sign_ins()
        {
            foreach (LicenceStatusOutcome outcome in Enum.GetValues(typeof(LicenceStatusOutcome)))
            {
                Assert.Equal(
                    outcome == LicenceStatusOutcome.Revoked || outcome == LicenceStatusOutcome.Suspended,
                    LicenceStatusCheck.StopsSignIns(outcome));
            }

            await Task.CompletedTask;
        }

        [Fact]
        public void Only_current_and_aging_permit()
        {
            foreach (LeaseState state in Enum.GetValues(typeof(LeaseState)))
            {
                Assert.Equal(state == LeaseState.Current || state == LeaseState.Aging, LicenceLease.Permits(state));
            }

            Assert.False(LicenceLease.Permits(default));
        }

        private string[] Keys()
        {
            return new[] { _vendor.PublicKeyJwk };
        }

        private string Licence(int issuedDaysAgo)
        {
            return _vendor.Issue(issuedAt: _now.AddDays(-issuedDaysAgo).UtcDateTime);
        }

        private Task<LicenceLease> Lease(string kept, string licence, int issuedDaysAgo)
        {
            return LicenceLease.EvaluateAsync(kept, licence, _now.AddDays(-issuedDaysAgo), Keys(), ServerId, _now);
        }

        private string Token(
            string status,
            string licence,
            int daysAgo,
            LicenceFactory signer = null,
            string audience = null,
            string hold = null)
        {
            var at = _now.AddDays(-daysAgo);

            var payload = "{"
                + "\"iss\":\"" + LicenceStatusCheck.Issuer + "\","
                + "\"aud\":\"" + (audience ?? ServerId) + "\","
                + "\"sub\":\"" + LicenceStatusClient.Fingerprint(licence) + "\","
                + "\"" + LicenceStatusCheck.StatusClaim + "\":\"" + status + "\","
                + (hold == null ? string.Empty : "\"" + LicenceStatusCheck.HoldClaim + "\":\"" + hold + "\",")
                + "\"iat\":" + EpochTime.GetIntDate(at.UtcDateTime) + ","
                + "\"nbf\":" + EpochTime.GetIntDate(at.UtcDateTime) + ","
                + "\"exp\":" + EpochTime.GetIntDate(at.AddDays(2).UtcDateTime)
                + "}";

            return new JsonWebTokenHandler().CreateToken(
                payload,
                new SigningCredentials((signer ?? _vendor).SigningKey, SecurityAlgorithms.RsaSha256));
        }
    }
}
