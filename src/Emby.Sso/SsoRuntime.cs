using System;
using System.Globalization;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Emby.Sso.Configuration;
using Emby.Sso.Protocol;

namespace Emby.Sso
{
    /// <summary>
    /// The process-wide state the plugin needs. Emby constructs authentication
    /// providers and API services independently, so the stores they must share
    /// live here.
    /// </summary>
    internal static class SsoRuntime
    {
        /// <summary>
        /// The one HttpClient every outbound provider fetch goes through, built
        /// around <see cref="OutboundGuardHandler"/> so that no fetch can reach
        /// an address inside this server's own network unless an administrator
        /// has said it may, and no redirect can carry one somewhere nobody
        /// configured.
        ///
        /// AllowAutoRedirect is off because the guard follows the hops itself
        /// and checks each one; leaving it on would let the transport follow a
        /// redirect before the guard ever saw where it went.
        ///
        /// The allowance is read through a delegate rather than captured,
        /// because this client is built once for the life of the process and
        /// the setting can be changed at any time from the configuration page.
        /// Protocol/ still reads no configuration of its own: the delegate is
        /// supplied from here, which is the Emby-facing side of the boundary.
        /// </summary>
        private static readonly HttpClient Http = CreateHttpClient();

        private static HttpClient CreateHttpClient()
        {
            var transport = new HttpClientHandler { AllowAutoRedirect = false };

            return new HttpClient(new OutboundGuardHandler(
                transport,
                () => Configuration?.AllowPrivateNetworkProvider == true))
            {
                Timeout = TimeSpan.FromSeconds(20),
            };
        }

        /// <summary>
        /// A SECOND client, used by exactly one thing: an administrator pressing
        /// Activate on the configuration page.
        ///
        /// Its own instance rather than a share of <see cref="Http"/> because
        /// the two want different timeouts and, more importantly, because the
        /// separation is the point - nothing on a sign-in path may ever reach
        /// this client. The activation call happens once, from the settings
        /// page; if the vendor's service is down, or gone forever, sign-ins are
        /// entirely unaffected, because the licence check is offline from the
        /// moment the licence is stored.
        ///
        /// It goes through the SAME <see cref="OutboundGuardHandler"/> with the
        /// SAME allowance, so an activation service address cannot be used to
        /// reach something on this server's own network any more than an issuer
        /// URL can. One consequence, deliberately accepted: pointing the
        /// activation override at a service on localhost or a LAN address for
        /// testing needs the private-address setting ticked, exactly as a
        /// private identity provider does.
        ///
        /// A short timeout, because somebody is watching the page.
        /// </summary>
        private static readonly HttpClient ActivationHttp = CreateActivationHttpClient();

        private static HttpClient CreateActivationHttpClient()
        {
            var transport = new HttpClientHandler { AllowAutoRedirect = false };

            return new HttpClient(new OutboundGuardHandler(
                transport,
                () => Configuration?.AllowPrivateNetworkProvider == true))
            {
                Timeout = TimeSpan.FromSeconds(15),
            };
        }

        private static readonly object ClientLock = new object();

        private static OidcClient _client;
        private static (string IssuerUrl, string ClientId, string ClientSecret, string Scopes, string UsernameClaim, string EmbyPublicBaseUrl, bool AllowInsecureHttp, string GroupsClaim, string RequiredGroup, bool AllowPrivateNetworkProvider) _clientKey;

        public static PendingLoginStore PendingLogins { get; } =
            new PendingLoginStore(() => DateTimeOffset.UtcNow, TimeSpan.FromMinutes(5));

        public static HandoffSecretStore HandoffSecrets { get; } =
            new HandoffSecretStore(() => DateTimeOffset.UtcNow, TimeSpan.FromSeconds(30));

        /// <summary>
        /// The one-time PINs a television sign-in is completed with. In memory,
        /// like the handoff secrets beside it - a PIN that does not survive a
        /// restart is correct, because the person holding one can get another
        /// in the time it takes to reload a page.
        ///
        /// One store per process, because two would each hold their own view of
        /// which PINs are live and the single-use rule would stop being one.
        /// </summary>
        public static SignInPinStore SignInPins { get; } =
            new SignInPinStore(() => DateTimeOffset.UtcNow, SignInPinStore.DefaultTtl);

        public static SsoCredentialValidator Validator { get; } =
            new SsoCredentialValidator(
                HandoffSecrets,
                SignInPins,
                GetClient,
                DirectGrantPermitted,
                PinSignInPermitted);

        public static PluginConfiguration Configuration => Plugin.Instance?.Configuration;

        /// <summary>
        /// This Emby server's own id, which the licence is bound to. Null until
        /// Emby has constructed the plugin - nothing in the reference assemblies
        /// promises it does that before it constructs the authentication
        /// provider or the API service - and null makes
        /// <see cref="LicenceCheck"/> refuse rather than skip the binding, which
        /// is the fail-closed direction. See <see cref="Plugin.ServerId"/>.
        /// </summary>
        public static string ServerId => Plugin.Instance?.ServerId;

        /// <summary>
        /// This build's informational version, which the activation request
        /// carries so the vendor can tell which plugin asked. Read off the
        /// assembly rather than from configuration; "unknown" when the attribute
        /// is absent, which only a build nobody produced with the project file
        /// would be.
        /// </summary>
        public static string PluginVersion
        {
            get
            {
                var attribute = typeof(SsoRuntime).Assembly
                    .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false);

                return attribute.Length > 0
                    ? ((System.Reflection.AssemblyInformationalVersionAttribute)attribute[0]).InformationalVersion
                    : "unknown";
            }
        }

        /// <summary>
        /// Redeems a code at the vendor's activation service. The ONLY caller is
        /// <c>Api/ActivationService</c>, reached by an administrator pressing
        /// Activate; see <see cref="ActivationHttp"/> and
        /// <see cref="Protocol.ActivationClient"/> for why nothing on a sign-in
        /// path may ever call it, and why the licence that comes back is
        /// verified here before anybody stores it.
        /// </summary>
        public static Task<ActivationResult> ActivateAsync(string code, CancellationToken cancellationToken)
        {
            // One read of Configuration, so a settings save racing this call
            // cannot have the address come from one configuration and the rest
            // from another.
            var configuration = Configuration;

            return ActivationClient.ActivateAsync(
                ActivationHttp,
                ActivationEndpoint.Resolve(configuration?.ActivationServiceUrl),
                code,
                ServerId,
                PluginVersion,
                LicencePublicKey.TrustedJwks,
                DateTimeOffset.UtcNow,
                cancellationToken);
        }

        /// <summary>
        /// The HTTP client the vendor-facing calls use - activation, the daily
        /// licence check, and update downloads. Exposed so the update path uses
        /// the SAME outbound guard as everything else: a service address
        /// pointing at a private or loopback address is refused unless the
        /// operator has explicitly allowed it.
        /// </summary>
        public static HttpClient ActivationHttpClient => ActivationHttp;

        /// <summary>
        /// The version of the plugin actually running, from the assembly Emby
        /// loaded. Taken from the assembly rather than from configuration or a
        /// constant, because it is what an update has to be newer THAN and a
        /// number that could drift from the running code would make the
        /// downgrade guard meaningless.
        /// </summary>
        public static Version RunningVersion
        {
            get
            {
                var name = typeof(SsoRuntime).Assembly.GetName();

                return name?.Version;
            }
        }

        /// <summary>
        /// The newest signed release that is newer than the running build, or
        /// null.
        ///
        /// Everything that makes an update safe happens inside this call and in
        /// ReleaseDownload: it can only ever return a release named by a
        /// manifest signed with the RELEASE key - never the licence key - and
        /// never one that is not strictly newer than what is running.
        /// </summary>
        public static Task<SignedRelease> FindUpdateAsync(CancellationToken cancellationToken)
        {
            var configuration = Configuration;

            return ReleaseClient.FetchAsync(
                ActivationHttp,
                ActivationEndpoint.Resolve(configuration?.ActivationServiceUrl),
                RunningVersion,
                ReleasePublicKey.TrustedJwks,
                DateTimeOffset.UtcNow,
                cancellationToken);
        }

        /// <summary>
        /// Everything that decides whether this server may sign somebody in on
        /// its licence, judged once: the licence itself, the legacy withdrawal
        /// flag, and the lease. The sign-in gate and the configuration page
        /// both ask here, so the page cannot say Active while a sign-in is
        /// being refused.
        /// </summary>
        public static async Task<LicenceVerdict> EvaluateLicenceAsync(DateTimeOffset now)
        {
            // One read, so a settings save racing this call cannot have the
            // licence and the lease come from two different configurations.
            var configuration = Configuration;

            var status = await LicenceCheck.EvaluateAsync(
                configuration?.LicenceKey,
                LicencePublicKey.TrustedJwks,
                ServerId,
                now).ConfigureAwait(false);

            if (!LicenceCheck.Permits(status.Outcome))
            {
                return new LicenceVerdict(status, null, false);
            }

            var lease = await LicenceLease.EvaluateAsync(
                configuration.LicenceLease,
                configuration.LicenceKey,
                status.IssuedAt,
                LicencePublicKey.TrustedJwks,
                ServerId,
                now).ConfigureAwait(false);

            return new LicenceVerdict(status, lease, configuration.LicenceRevoked);
        }

        private static readonly SemaphoreSlim LeaseRefreshLock = new SemaphoreSlim(1, 1);
        private static DateTimeOffset _lastLeaseRefresh = DateTimeOffset.MinValue;

        /// <summary>
        /// Asks the licensing service now, outside the daily task - unless it
        /// was already asked less than <paramref name="minimumInterval"/> ago.
        ///
        /// One at a time, and counted from the last ATTEMPT rather than the
        /// last success: when the service is unreachable, one sign-in in the
        /// interval waits for the timeout and the rest are answered at once
        /// from what is stored. Never throws; the caller re-evaluates the
        /// licence afterwards either way.
        /// </summary>
        public static async Task RefreshLeaseAsync(TimeSpan minimumInterval)
        {
            try
            {
                await LeaseRefreshLock.WaitAsync().ConfigureAwait(false);
            }
            catch (Exception)
            {
                return;
            }

            try
            {
                var now = DateTimeOffset.UtcNow;

                if (now - _lastLeaseRefresh < minimumInterval)
                {
                    return;
                }

                _lastLeaseRefresh = now;

                await CheckLicenceStatusAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // No answer. Nothing changes.
            }
            finally
            {
                LeaseRefreshLock.Release();
            }
        }

        /// <summary>
        /// The licence check against the vendor: the daily task's, and the one
        /// the gate makes itself when a lease is running out.
        ///
        /// NO ANSWER CHANGES NOTHING. No licence, no server id, no network, an
        /// unsigned answer, an answer about another server - all of them leave
        /// the configuration exactly as it was. Only a correctly signed answer
        /// is stored, and it is stored whole, because the signed token is what
        /// <see cref="LicenceLease"/> counts from.
        /// </summary>
        public static async Task<LicenceStatusAnswer> CheckLicenceStatusAsync(CancellationToken cancellationToken)
        {
            var configuration = Configuration;
            var licence = configuration?.LicenceKey;

            if (string.IsNullOrWhiteSpace(licence))
            {
                // Nothing to ask about. An unlicensed server is already refusing
                // sign-ins for a reason that has nothing to do with revocation.
                return LicenceStatusAnswer.NoAnswer;
            }

            var answer = await LicenceStatusClient.CheckAsync(
                ActivationHttp,
                ActivationEndpoint.Resolve(configuration.ActivationServiceUrl),
                ServerId,
                licence,
                PluginVersion,
                LicencePublicKey.TrustedJwks,
                DateTimeOffset.UtcNow,
                cancellationToken).ConfigureAwait(false);

            var outcome = answer.Outcome;

            if (outcome == LicenceStatusOutcome.NoAnswer)
            {
                return answer;
            }

            var revoked = LicenceStatusCheck.StopsSignIns(outcome);
            var plugin = Plugin.Instance;

            if (plugin == null)
            {
                return answer;
            }

            // A renewal goes through the same validation as an activation and
            // must run longer than what is held; anything else keeps the old
            // licence. Evaluated against the licence read above, so a settings
            // save that changed it meanwhile is not overwritten with a renewal
            // of the old one.
            if (answer.RenewedLicence != null)
            {
                answer.Renewal = await LicenceRenewal.EvaluateAsync(
                    answer.RenewedLicence,
                    licence,
                    LicencePublicKey.TrustedJwks,
                    ServerId,
                    DateTimeOffset.UtcNow).ConfigureAwait(false);

                if (answer.Renewal.Accepted && string.Equals(plugin.Configuration.LicenceKey, licence, StringComparison.Ordinal))
                {
                    plugin.Configuration.LicenceKey = answer.RenewedLicence.Trim();
                }
                else if (!string.Equals(plugin.Configuration.LicenceKey, licence, StringComparison.Ordinal))
                {
                    // The licence was replaced while this ran (an activation,
                    // or a save). This answer is about one this server no
                    // longer holds, so none of it is stored.
                    if (answer.Renewal.Accepted)
                    {
                        answer.Renewal = LicenceRenewal.Superseded();
                    }

                    return answer;
                }
            }
            else if (!string.Equals(plugin.Configuration.LicenceKey, licence, StringComparison.Ordinal))
            {
                return answer;
            }

            plugin.Configuration.LicenceRevoked = revoked;

            // The token is about the licence that was asked about. When that
            // was just replaced by a renewal the token no longer matches it and
            // is dropped: the renewed licence's own issue date starts its lease.
            plugin.Configuration.LicenceLease = answer.Renewal != null && answer.Renewal.Accepted
                ? string.Empty
                : answer.Token ?? string.Empty;
            plugin.Configuration.LicenceCheckedUtc =
                DateTimeOffset.UtcNow.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

            plugin.SaveConfiguration();

            return answer;
        }

        /// <summary>
        /// The purchase link the configuration page shows, carrying this
        /// server's id so the shop does not have to ask for it. Null when there
        /// is no server id or no usable service address, and the page then
        /// shows no link rather than a broken one.
        /// </summary>
        public static string BuyUrl()
        {
            return ActivationEndpoint.BuildBuyUrl(
                ActivationEndpoint.Resolve(Configuration?.ActivationServiceUrl),
                ServerId);
        }

        private static readonly object SubjectBindingLock = new object();
        private static SubjectBindingStore _subjectBindings;

        /// <summary>
        /// The durable map from identity-provider subject to Emby account, which
        /// both sign-in paths consult before they admit anybody. See
        /// <see cref="SubjectBindingStore"/> for what it defends and why every
        /// one of its failure modes is a refusal.
        ///
        /// Built lazily rather than in a static initialiser because the path
        /// comes from <see cref="Plugin"/>, and nothing in the reference
        /// assemblies promises that Emby has constructed the plugin before it
        /// constructs the authentication provider or the API service. Until it
        /// has, this hands back <see cref="SubjectBindingStore.Unavailable"/> -
        /// which refuses everything - and does NOT cache it, so a sign-in that
        /// arrives a moment later gets the real store.
        ///
        /// One instance per process once built, because a second instance would
        /// hold a second in-memory view of the same file and two concurrent
        /// first sign-ins could each bind the same account.
        /// </summary>
        public static SubjectBindingStore SubjectBindings
        {
            get
            {
                lock (SubjectBindingLock)
                {
                    if (_subjectBindings != null)
                    {
                        return _subjectBindings;
                    }

                    var path = Plugin.Instance?.SubjectBindingFilePath;

                    if (string.IsNullOrWhiteSpace(path))
                    {
                        return SubjectBindingStore.Unavailable;
                    }

                    _subjectBindings = new SubjectBindingStore(path, () => DateTimeOffset.UtcNow);

                    return _subjectBindings;
                }
            }
        }

        /// <summary>
        /// Whether a direct grant - a native client's real password, handed to
        /// this process and re-transmitted to the identity provider - may be
        /// performed at all.
        ///
        /// It is NOT simply EnableDirectGrant. "Allow plain HTTP (testing only)"
        /// switches off the scheme refusals that stand in front of the browser
        /// flow, and with both settings on this server would relay every native
        /// client's password in cleartext and fetch the id_token whose groups
        /// claim decides authorisation over an unauthenticated channel - the
        /// exact substitution attack /Sso/Start refuses to start a flow for. The
        /// browser flow's insecure mode is not the same bargain: there the
        /// password goes from the user's own browser to the identity provider
        /// and this server never sees it. So the two settings are mutually
        /// exclusive, and the direction of the refusal is the safe one - plain
        /// HTTP turns password sign-in OFF, it never turns a protection off.
        ///
        /// A single read of Configuration, so a settings save racing this call
        /// cannot have one clause read one configuration and the other another.
        /// Refusing here surfaces as the ordinary "password sign-in is
        /// disabled" refusal, which is what it is.
        /// </summary>
        private static bool DirectGrantPermitted()
        {
            var configuration = Configuration;

            return configuration != null
                && configuration.EnableDirectGrant
                && !configuration.AllowInsecureHttp;
        }

        /// <summary>
        /// Whether a one-time PIN may be redeemed at all.
        ///
        /// Read live, on every attempt, and NOT tied to
        /// <see cref="PluginConfiguration.EnableDirectGrant"/>: they are
        /// different bargains and must be switched separately. A direct grant
        /// hands this process a person's real identity-provider credential and
        /// re-transmits it, and cannot do MFA; a PIN is a value this server
        /// itself issued, minutes long, single use, bound to one account, and
        /// issued only at the end of a full browser sign-in that DID do MFA. An
        /// operator who refuses the first has every reason to want the second.
        ///
        /// Deliberately NOT refused by "Allow plain HTTP", which does refuse a
        /// direct grant. The reason that setting kills the direct grant is that
        /// it would put the user's real password on the wire in cleartext, and
        /// there is no such password here. A PIN is the same kind of thing as
        /// the browser handoff secret, which plain HTTP has always been allowed
        /// to carry: server-issued, single-use, and worthless the moment it is
        /// used - an eavesdropper who sees a PIN sees it inside the request
        /// that is spending it.
        /// </summary>
        private static bool PinSignInPermitted()
        {
            return Configuration?.EnablePinSignIn == true;
        }

        /// <summary>The callback URL registered with the identity provider.</summary>
        public static string RedirectUri()
        {
            var configuration = Configuration;

            return configuration == null ? null : BuildRedirectUri(configuration);
        }

        /// <summary>Returns null when the plugin has not been configured.</summary>
        public static OidcClient GetClient()
        {
            var configuration = Configuration;

            if (configuration == null || !configuration.IsConfigured)
            {
                return null;
            }

            // Single read of Configuration for this call: everything below is derived
            // from this one snapshot, so a settings save racing this call cannot mix
            // fields from two different configurations into one OidcOptions.
            var redirectUri = BuildRedirectUri(configuration);

            // Rebuild whenever a setting that shapes the client changes. Compared as
            // individual fields (not a delimited string) so a delimiter appearing
            // inside one field - a ClientSecret containing '|', say - can never make
            // two different configurations collide onto the same key.
            var key = (
                configuration.IssuerUrl,
                configuration.ClientId,
                configuration.ClientSecret,
                configuration.Scopes,
                configuration.UsernameClaim,
                configuration.EmbyPublicBaseUrl,
                configuration.AllowInsecureHttp,
                configuration.GroupsClaim,
                configuration.RequiredGroup,

                // Not used to build the OidcClient - the outbound guard reads
                // it live - but changing it must still discard the cached
                // client, because IdentityModel's ConfigurationManager caches
                // the discovery document for hours and an operator who has just
                // permitted their private-network provider should not have to
                // wait that out.
                configuration.AllowPrivateNetworkProvider);

            lock (ClientLock)
            {
                if (_client != null && _clientKey.Equals(key))
                {
                    return _client;
                }

                _client = new OidcClient(Http, new OidcOptions
                {
                    IssuerUrl = configuration.IssuerUrl,
                    ClientId = configuration.ClientId,
                    ClientSecret = configuration.ClientSecret,
                    Scopes = configuration.Scopes,
                    RedirectUri = redirectUri,
                    UsernameClaim = configuration.UsernameClaim,
                    GroupsClaim = configuration.GroupsClaim,

                    // The flag, not the address: Protocol/ never reads
                    // configuration itself, and deriving this from whether the
                    // issuer URL happens to start with "https://" would make it
                    // impossible for this to ever refuse an http:// issuer - the
                    // exact tautology this replaces.
                    RequireHttps = !configuration.AllowInsecureHttp,
                });
                _clientKey = key;

                return _client;
            }
        }

        private static string BuildRedirectUri(PluginConfiguration configuration)
        {
            // No "/emby" prefix. Emby serves a plugin's routes both bare and
            // under /emby, case-insensitively - verified against 4.9.5.0 - so
            // the shorter form is the one worth showing people, and it is the
            // one registered with the identity provider.
            //
            // CHANGING THIS BREAKS SIGN-IN until the identity provider's list of
            // allowed redirect URIs contains the new value. They are compared as
            // strings by the provider, not resolved.
            return configuration.EmbyPublicBaseUrl.TrimEnd('/') + SsoRoutes.CallbackPath;
        }
    }
}
