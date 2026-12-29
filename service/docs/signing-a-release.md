# Signing and publishing a plugin update

*This page is for the vendor, not for an operator installing the plugin.*

An operator who opens the plugin's configuration page sees **Download and
install** only when their server has been offered a newer version. That offer
comes from one signed statement — a *release manifest* — that says: this
version, this file's SHA-256, at this address. Nothing else can produce that
offer, and nothing installs without one.

Making that statement is the last step of a release, and the tag's pipeline
does it by itself: the `sign-release` job signs the build that pipeline just
made and publishes it on the licence service.

## Where everything lives

The point of the arrangement is the last column: nothing that answers the
internet, and nothing that runs builds, holds the key that ships code.

| What | Where | Holds |
| --- | --- | --- |
| **The licence service** | `https://license.koper.cloud` | The customer list, the redemption codes, and the **licence** key. Answers the internet. |
| **The licence key** | Mounted into the licence service | Signs licences. Stolen, it costs sales. |
| **The release key** | OpenBao's transit engine, as `emby-release`. Imported once, not exportable | Signs code. Stolen, it owns every customer's media server - which is why it can only be *used*, never read. |
| **The build pipeline** | GitLab CI | Neither key. On a protected tag it may ask OpenBao for one signature. |

The concrete host names are in the repository's private runbook, not here.

!!! warning "The two keys are not interchangeable"

    The **licence key** signs licences and lives with the licence service. The
    **release key** signs code and must not. A manifest signed with the licence
    key verifies nowhere: the licence service refuses it, and so does every
    plugin.

## Every release: push the tag

```bash
git tag -a v1.0.6 -m "v1.0.6: what changed"
git push origin v1.0.6
```

That is the whole release. The pipeline tests, audits the dependencies, builds,
publishes the file to the package registry and creates the GitLab Release, and
then `sign-release` (`ci/sign-release.sh`):

1. takes the build job's `Emby.Sso.dll` and checks it against that job's
   checksum;
2. logs in to OpenBao with the job's own ID token and has the manifest signed;
3. posts the file and the manifest to the licence service's `POST /v1/release`;
4. reads the manifest and the public download back, and fails unless the
   service serves exactly the file that was signed for.

Watch the job once it is green: its last lines name the version and say the
service serves it.

### Who can release

Whoever may push a **protected** `v*` tag. That is the whole access control, so
it is worth knowing exactly what stands behind it:

- The job carries no secret. GitLab mints an ID token for it that states the
  project, the ref, whether the ref is protected, and the environment. A job
  cannot choose those claims.
- OpenBao's role `emby-sso-release-signing` accepts that token only from this
  project (by numeric id), on a protected tag, in the environment
  `release-signing`. A branch pipeline, a merge request, a fork and an
  unprotected tag are refused.
- What it hands back lives ten minutes and can do one thing: have something
  signed with `emby-release`. It cannot read the key; nobody can.

`v*` must therefore be a protected tag (**Settings → Repository → Protected
tags**, *Allowed to create: Maintainers*). If it is not, the job fails at the
login with a message that says so, and nothing is signed.

What this arrangement does **not** protect against is the pipeline itself: the
job signs whatever the build job produced, so a dependency that tampers with
the build, or a compromised runner that executes this job, gets a real
signature for it. That was equally true when a person signed the pipeline's
output by hand without rebuilding it. The dependency audit and the pinned SDK
image are what stand in front of that.

### Why publishing needs no password

`POST /v1/release` takes the same two fields the admin page's form does and
runs the same check: the manifest must verify against the release public key,
name a version newer than the one published, point at this service's download
address, and the file must hash to what it was signed for. Anything else is
refused and nothing is stored. The signature *is* the credential - nobody
who cannot have OpenBao sign can produce a pair it accepts. It is rate-limited,
capped at 32 MB, and recorded in the admin audit.

### If the job fails, or to release again

Re-run `sign-release` from the pipeline page. It is safe to run twice: a
version that is already published with this exact file is left alone, and the
same version with a *different* file is refused - cut a new version instead of
moving a tag.

The admin page's **Release** form (choose the file, paste the manifest, press
**Publish**) still exists and runs the same checks, for a manifest signed some
other way.

## Why the service hosts the file

The manifest names an address, and that address has to answer an Emby server
that has no account anywhere and sends no credential.

A package registry behind a sign-in cannot do that, and the failure is silent
in the worst way: the manifest verifies, the admin page says published, and
every customer's server reports the download unreachable. The licence service
is already the one address every plugin is configured to reach, so that is
where the file goes — `/v1/release/download`, with `/v1/release/download.sha256`
beside it for operators installing by hand.

**Serving the file grants that host nothing.** The bytes are checked against
the SHA-256 in the signed manifest by the plugin that downloads them. Somebody
who takes the licence service can stop serving the file, or serve garbage; they
cannot make an Emby server install either, because they cannot sign a manifest
for what they served.

## Once, before the first release

### The release key

The release key was generated once, offline, and imported into OpenBao's
transit engine as `emby-release` (bring-your-own-key import). An imported key
cannot be exported again and is not rotated by accident; OpenBao only ever
signs with it. Its public half is what the next two steps use. If a copy of
the private half still exists outside OpenBao, it is a second way to ship code
that none of the controls above cover: destroy it, or keep it offline as the
break-glass copy and know where it is.

### Compile the public half into the plugin

The public JWK is in `TrustedJwks` in
`src/Emby.Sso/Protocol/ReleasePublicKey.cs`, and its key id is
`RELEASE_KEY_ID` in `ci/sign-release.sh` - the `kid` every manifest carries.

A plugin that does not carry the key cannot be offered an update by anybody,
including you. This is the same trusted-set arrangement as the licence key, so
rotation works the same way — see [Rotating and revoking a signing
key](key-rotation.md).

### Let the pipeline ask for signatures

Two things, both outside this repository:

- OpenBao: the JWT role `emby-sso-release-signing`, bound to this project, a
  protected tag and the environment `release-signing`, with the policy that
  allows `transit/sign/emby-release` and nothing else.
- GitLab: `v*` as a protected tag, *Allowed to create: Maintainers*.

### Tell the licence service the public half

Set two variables in the service's environment and restart it:

```yaml
environment:
  LICENCE_PUBLIC_BASE_URL: https://license.koper.cloud
  LICENCE_RELEASE_PUBLIC_KEYS: '{"kty":"RSA","n":"...","e":"AQAB"}'
```

`LICENCE_RELEASE_PUBLIC_KEYS` is what lets the Release page check a manifest
before storing it. Without it, the page refuses everything. The service is not
trusted to decide whether a manifest is genuine — every plugin checks again,
and that check is the real one — but a manifest signed with the wrong key
should be caught on your screen rather than by every customer at once.

`LICENCE_PUBLIC_BASE_URL` is how the service knows what address to serve the
file from, and therefore what the pipeline signs for. Without it the service
hosts nothing.

## What happens after you publish

Nothing, immediately. Publishing installs nothing and notifies nobody.

Each licensed server asks once a day, at an hour derived from its own server id
so they do not all ask at once. If the manifest names a version newer than the
one it is running, the plugin shows **Update available**. The operator presses
the button; the server downloads the file, hashes it, and compares that hash to
the signed one in constant time. Only on a match is anything written, and even
then Emby is not restarted — the page asks the operator to restart when
convenient.

A server running a *newer* version than the manifest names is offered nothing.
Re-publishing an old manifest, by accident or by somebody who has taken the
licence service, cannot downgrade anybody.

## If something is wrong

**`sign-release` says OpenBao refused this job.** The tag is not protected, or
the job ran somewhere the role does not accept. Nothing was signed. Protect
`v*` and push the tag again.

**`sign-release` says the service refused the release.** The message from the
service follows it and names the reason; the entries below are the usual ones.
Nothing was stored.

**The Release page says it has no release public key.**
`LICENCE_RELEASE_PUBLIC_KEYS` is unset or unparseable. The service keeps
serving whatever manifest was already stored and refuses new ones until it is
set.

**The Release page says the file is not the one the manifest was signed for.**
Two builds of the same name. The manifest is for the file the pipeline built;
upload that one.

**The Release page says the manifest points somewhere else.** It was signed for
a different address — usually because `LICENCE_SERVICE` was set, or
`LICENCE_PUBLIC_BASE_URL` changed after signing. Re-run `sign-release`.

**Nobody is offered the update.** Check, in order: that the version is genuinely
newer than what servers run; that `/v1/release` returns the manifest; and that
`/v1/release/download` answers `200` to a `curl` from somewhere that has never
authenticated to anything of yours.

**A server reports the download did not match.** Nothing was written, and that
is the design working. The file at that address is not the file that was signed
for. Publish the pair again, together.
