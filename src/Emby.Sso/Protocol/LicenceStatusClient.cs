using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json.Linq;

namespace Emby.Sso.Protocol
{
    /// <summary>
    /// Asks the vendor whether this server's licence is still good, once a day.
    ///
    /// EVERYTHING HERE IS ALLOWED TO FAIL, and failing means "no answer", which
    /// means nothing changes. There is no retry, no backoff, no escalation and
    /// no error worth surfacing to a user: the plugin asked, it did not get a
    /// usable answer, it will ask again tomorrow. The only thing that must never
    /// happen is a failure that stops sign-ins, and the only way to stop them is
    /// a correctly signed revocation.
    ///
    /// THE LICENCE ITSELF IS NEVER SENT. What goes out is this server's id and
    /// the licence's SHA-256, both of which the vendor already has, and this
    /// build's version. A fingerprint is one-way, so a service that received
    /// it - or anything that intercepted it - learns nothing it could use as a
    /// licence.
    ///
    /// The version is there because activation is the only other call that
    /// carries one, and a licensed server never activates again: without it the
    /// vendor goes on reporting the version a server was activated with long
    /// after it has been updated. A service too old to read it ignores it.
    ///
    /// It goes through the same outbound guard as everything else, so a
    /// configured service address pointing at a private or loopback address is
    /// refused unless the operator has explicitly allowed that.
    /// </summary>
    internal static class LicenceStatusClient
    {
        /// <summary>
        /// Short. This runs unattended on a timer and its answer is optional, so
        /// there is no reason to hold a connection open waiting for a service
        /// that is not answering.
        /// </summary>
        public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

        /// <summary>
        /// The most this will read. An answer is one small JWT; anything larger
        /// is not one, and reading it would be doing work for whoever sent it.
        /// </summary>
        public const int MaximumResponseBytes = 16 * 1024;

        /// <summary>
        /// Returns what the vendor said, or <see cref="LicenceStatusOutcome
        /// .NoAnswer"/> for every way that can fail.
        /// </summary>
        public static async Task<LicenceStatusAnswer> CheckAsync(
            HttpClient client,
            string serviceBase,
            string serverId,
            string licence,
            string pluginVersion,
            IReadOnlyList<string> publicKeyJwks,
            DateTimeOffset now,
            CancellationToken cancellationToken)
        {
            if (client == null || string.IsNullOrWhiteSpace(serverId) || string.IsNullOrWhiteSpace(licence))
            {
                return LicenceStatusAnswer.NoAnswer;
            }

            if (!ActivationEndpoint.TryBuildStatusUrl(serviceBase, out var url, out _))
            {
                return LicenceStatusAnswer.NoAnswer;
            }

            var fingerprint = Fingerprint(licence);

            string body;

            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, url)
                {
                    Content = new StringContent(
                        BuildRequest(serverId, fingerprint, pluginVersion),
                        Encoding.UTF8,
                        "application/json"),
                };

                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

                timeout.CancelAfter(Timeout);

                using var response = await client.SendAsync(request, timeout.Token).ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    // Including 501, which is what a vendor deployment that does
                    // not sign for itself answers. Not an error - there is
                    // simply no revocation service, and nothing changes.
                    return LicenceStatusAnswer.NoAnswer;
                }

                body = await ReadCappedAsync(response, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Every network failure, every timeout, every refusal by the
                // outbound guard, and cancellation at shutdown. All the same
                // thing: no answer.
                return LicenceStatusAnswer.NoAnswer;
            }

            return await ReadAnswerAsync(body, publicKeyJwks, serverId, fingerprint, now).ConfigureAwait(false);
        }

        /// <summary>
        /// The request body, built the way <see cref="ActivationMessage.BuildRequest"/>
        /// builds the activation's, version included: "unknown" for a build
        /// without one, exactly as activation sends it.
        /// </summary>
        public static string BuildRequest(string serverId, string fingerprint, string pluginVersion)
        {
            var body = new JObject
            {
                ["serverId"] = (serverId ?? string.Empty).Trim(),
                ["fingerprint"] = fingerprint ?? string.Empty,
                ["pluginVersion"] = string.IsNullOrWhiteSpace(pluginVersion) ? "unknown" : pluginVersion.Trim(),
            };

            return body.ToString(Newtonsoft.Json.Formatting.None);
        }

        /// <summary>
        /// Reads a reply body: the status token is verified, and the renewed
        /// licence beside it is carried along only when that verdict is valid.
        /// The licence is NOT checked here - that is <see cref="LicenceRenewal"/>.
        /// </summary>
        public static async Task<LicenceStatusAnswer> ReadAnswerAsync(
            string body,
            IReadOnlyList<string> publicKeyJwks,
            string serverId,
            string fingerprint,
            DateTimeOffset now)
        {
            var token = ReadString(body, "status");

            var outcome = await LicenceStatusCheck
                .ReadAsync(token, publicKeyJwks, serverId, fingerprint, now)
                .ConfigureAwait(false);

            return new LicenceStatusAnswer(outcome, ReadString(body, "licence"), token);
        }

        /// <summary>
        /// The SHA-256 of the licence, in the shape the service records - the
        /// literal "sha256:" and 64 lowercase hex characters. It must match
        /// <c>Emby.Sso.Licensing.LicenceFormat.Fingerprint</c> character for
        /// character, or the vendor will never find the licence being asked
        /// about and every answer will be "unknown".
        /// </summary>
        public static string Fingerprint(string licence)
        {
            using (var sha = System.Security.Cryptography.SHA256.Create())
            {
                var hash = sha.ComputeHash(Encoding.UTF8.GetBytes(licence));
                var text = new StringBuilder("sha256:", 71);

                foreach (var b in hash)
                {
                    text.Append(b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
                }

                return text.ToString();
            }
        }

        /// <summary>
        /// Pulls a string property out of {"status":"...","licence":"..."} without a JSON parser, the
        /// way ActivationMessage does: the body is from a service this build
        /// does not trust yet, and the token that comes out of it is about to be
        /// verified cryptographically anyway. Nothing here believes anything. A
        /// value that is not a string (a number, null) reads as absent.
        /// </summary>
        private static string ReadString(string body, string name)
        {
            if (string.IsNullOrEmpty(body))
            {
                return null;
            }

            var key = "\"" + name + "\"";

            var at = body.IndexOf(key, StringComparison.Ordinal);

            if (at < 0)
            {
                return null;
            }

            var colon = body.IndexOf(':', at + key.Length);

            if (colon < 0)
            {
                return null;
            }

            var open = body.IndexOf('"', colon + 1);

            if (open < 0 || body.Substring(colon + 1, open - colon - 1).Trim().Length > 0)
            {
                return null;
            }

            var close = body.IndexOf('"', open + 1);

            return close < 0 ? null : body.Substring(open + 1, close - open - 1);
        }

        private static async Task<string> ReadCappedAsync(HttpResponseMessage response, CancellationToken cancellationToken)
        {
            using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);

            var buffer = new byte[MaximumResponseBytes];
            var filled = 0;

            while (filled < buffer.Length)
            {
                var read = await stream.ReadAsync(buffer, filled, buffer.Length - filled, cancellationToken)
                    .ConfigureAwait(false);

                if (read == 0)
                {
                    break;
                }

                filled += read;
            }

            return Encoding.UTF8.GetString(buffer, 0, filled);
        }
    }
}
