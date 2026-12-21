# morphe provider template — any manager app as a sigil provider

date: 2026-12-21. model (fahad): sigil generalized framework / protocol /
picker / transport adapters live in this repo and stay manager-agnostic —
no manager names in framework or protocol code, ever. each manager app
gets a morphe patch (private fork + private bundle, per existing
convention) that injects a small extension implementing the sigil provider
protocol inside the manager's own process, reusing its vault, unlock and
passkey code. bitwarden is the first instance (`docs/morphe-bitwarden.md`);
this doc is the reusable contract for the next ones. the standalone
reference provider stays as the protocol's ground truth.

## 1. protocol surface a patch must implement

defined by `protocol/` in this repo: `ISigilProvider.aidl` +
`SigilProtocol` constants. a patch implements exactly this, nothing more:

- discovery: exported service with intent-filter action
  `io.github.fahadbinhussain.sigil.CredentialProviderService`
  (`SigilProtocol.ACTION_PROVIDER_SERVICE`). framework discovers via
  `queryIntentServices`, then binds explicitly by package+component.
- query phase (bound service, aidl, no ui, must answer fast):
  - `Bundle beginGetCredential(Bundle request)`
  - `Bundle beginCreateCredential(Bundle request)`
  - return bundle with `KEY_ENTRIES` = `ArrayList<Bundle>`, empty list =
    "not mine". each entry: `KEY_ENTRY_ID`, `KEY_ENTRY_TITLE`,
    `KEY_ENTRY_SUBTITLE`, `KEY_ENTRY_TYPE`, `KEY_ENTRY_LAST_USED`.
- finish phase (activity, unlock + uv + sign inside the manager):
  - exported activity, intent-filters `ACTION_FINISH_GET` /
    `ACTION_FINISH_CREATE`; framework sets target package explicitly and
    starts it for result with the request bundle as extras.
  - result bundle fields: get -> `KEY_CREDENTIAL_ID`,
    `KEY_CLIENT_DATA_JSON`, `KEY_AUTHENTICATOR_DATA`, `KEY_SIGNATURE`,
    `KEY_USER_HANDLE`; create -> `KEY_CREDENTIAL_ID`,
    `KEY_CLIENT_DATA_JSON`, `KEY_ATTESTATION_OBJECT`. failure ->
    `KEY_ERROR_CODE` + `KEY_ERROR_MESSAGE` (typed codes in
    `SigilProtocol`: `ERR_USER_CANCELLED`, `ERR_NO_CREDENTIAL`,
    `ERR_PROVIDER_LOCKED`, `ERR_ORIGIN_MISMATCH`, `ERR_UV_FAILED`,
    `ERR_INTERNAL`).
- request bundle fields (framework -> provider): `KEY_OPERATION`,
  `KEY_RP_ID`, `KEY_RP_NAME`, `KEY_ORIGIN`, `KEY_CHALLENGE`,
  `KEY_CLIENT_DATA_HASH`, `KEY_USER_VERIFICATION`, `KEY_MEDIATION`,
  `KEY_ALLOW_CREDENTIAL_IDS` / `KEY_EXCLUDE_CREDENTIAL_IDS`
  (`ArrayList<byte[]>`), `KEY_USER_ID`, `KEY_USER_NAME`,
  `KEY_USER_DISPLAY_NAME`, `KEY_ALGORITHMS` (`int[]` cose ids),
  `KEY_ENTRY_ID` (the entry the user picked in query phase).
- protocol code inside the extension is copied from this repo's
  `protocol/` sources at patch build time and version-stamped in the
  extension (manifest meta-data). if protocol changes, every patch
  rebuilds; framework must tolerate older provider protocol versions by
  failing loudly with a named version error, never by guessing fields.

## 2. injected service/activity shape

- one extension dex merged via morphe `extendWith`, own package
  `io.github.fahadbinhussain.sigil.morphe.<manager>`, plain java/kotlin,
  no dependency on the manager's renamed internals if avoidable.
- manifest resource patch adds exactly: the provider service, the finish
  activity (translucent, `excludeFromRecents=true`), protocol-version
  meta-data. no permission additions beyond what the manager already has
  unless named in the patch description.
- finish activity is a translator, not a vault: preferred pattern is
  synthesizing whatever request the manager's own credential flow already
  consumes (system credential-manager request extras, deep link, internal
  intent) and launching the manager's own unlock/passkey ui for result,
  then mapping its result back to sigil fields. direct calls into manager
  internals (reflection over R8 names, di-graph entry points) are the
  labelled 2nd method, only when no intent-shaped surface exists, and the
  patch description must say so loudly.
- private keys never leave the manager process; extension handles only
  options in, assertion/attestation out. no logging of challenge-bound
  secrets, credential ids beyond length, or user names in release builds.

## 3. unlock / uv contract

- finish phase must run the manager's real unlock (master password /
  biometric / pin per the user's own manager settings) before any sign or
  create, unless the vault is already unlocked within the manager's own
  timeout policy. sigil never asks for, sees, or stores the master
  password.
- uv: honour `KEY_USER_VERIFICATION` (`required` must produce real uv —
  biometric/device credential/manager unlock counted only if the manager
  itself counts it; `preferred`/`discouraged` follow manager policy).
  authenticatorData UP always set, UV flag only when uv actually happened.
  never fake the UV flag to satisfy an rp.
- per-item reprompt policies in the manager (e.g. master-password
  re-entry flags) must be honoured by reusing manager ui; if the
  translator pattern bypasses them, that is a release-blocking bug, not a
  trade-off.
- origin/rp binding: provider must not sign for an rpId/origin pair the
  framework didn't supply; framework owns origin verification (chrome
  origin, native asset-links), provider owns vault-side rp matching. if
  the manager derives origin itself, verify the produced clientDataJSON
  origin equals `KEY_ORIGIN` before returning; mismatch =
  `ERR_ORIGIN_MISMATCH`, loud.

## 4. metadata-only query + locked-vault behaviour

- query phase never unlocks, never shows ui, never touches the network.
- locked vault (or unknown state): return at most one generic entry
  ("unlock <manager>") per op — no credential ids, user names, rp matches,
  counts, or last-used times. whether any matching passkey exists must be
  unlearnable while locked.
- unlocked: entries may carry title/subtitle (rp name, user name) and
  last-used, matching what the manager would show the system credential
  manager. entry ids are opaque to framework (cipher id, credential id
  hash, index — provider's choice, stable within one request).
- not logged in / no account: same single generic entry (finish lands in
  manager login ui) or empty list — pick one per manager, document it in
  the patch, never leak account existence differences beyond that choice.
- create query: entry offered when the manager can store a new passkey;
  exclude-list matches are decided in finish (manager ui prompts
  overwrite/duplicate), not leaked in query.

## 5. error / cancel / fallthrough semantics

- user cancels anywhere in manager ui -> `ERR_USER_CANCELLED`; framework
  then applies the user's fallthrough setting (google/other provider vs
  return cancellation to the app). provider never retries on its own,
  never pops ui twice for one request.
- no matching credential after unlock -> `ERR_NO_CREDENTIAL`, distinct
  from cancel, so framework can fall through without blaming the user.
- unlock refused/timeout/lockout -> `ERR_PROVIDER_LOCKED` or
  `ERR_UV_FAILED` as appropriate, message preserved from manager.
- any internal failure -> `ERR_INTERNAL` with the real exception class +
  message in `KEY_ERROR_MESSAGE`. no silent empty result, no fake success,
  no fallback engine inside the provider (rule: fail loudly; a genuine 2nd
  method is labelled in ui/patch description).
- conditional/immediate mediation (`KEY_MEDIATION`): answer only if the
  manager can complete without ui beyond its normal unlock; otherwise
  return `ERR_NO_CREDENTIAL` immediately, never pop the picker.
- exactly one result per finish launch; activity must finish on every
  path including manager ui process death (result = cancel/internal,
  named).

## 6. signature / package decision (per manager, recorded in patch)

- patched apk is never signed by the manager vendor. same package name =
  cannot install over official; replacing official means uninstall +
  data loss. default: rename package (morphe clone patch), side-by-side
  install, official app untouched, user logs in fresh in patched app.
  replacing official needs fahad's explicit yes per manager, every time.
- rename fallout checklist per manager: autofill service identity,
  credential-provider identity (android 14+), app-links/assetlinks,
  push (fcm config is package+signature bound — expect dead push, label
  it), play integrity/billing, biometric keystore re-enrollment,
  deep-link schemes, companion-app pairing. each item: works / dead /
  re-setup-needed, written in the patch description, no silent breakage.
- trust both ways: framework pins provider package + signing cert sha-256
  after user-confirmed pairing and refuses cert changes loudly; provider
  verifies calling package + cert is the sigil framework before showing
  any ui or answering query with unlocked metadata. same signing key for
  framework + patched apps enables signature-level permission; otherwise
  cert-pin allowlists both sides. discovery by intent action alone is
  never trust — any app can declare the action.
- signing keys live in the vault, never in repos/chat. bundle distribution
  private (anacreon secret path) by default; public patch source only
  under the manager's licence terms (e.g. GPL-3.0) with fahad's yes;
  patched apks are never published. paid-unlock content never enters a
  public bundle (standing rule).

## 7. version pinning / drift checklist per target app

- compatibility entry pins exact package + version(s); patch build
  verifies anchor strings/components it depends on (activity class names,
  intent actions, extras keys, public api shapes) exist in the target apk
  and fails loudly when absent. no "probably still works" version bumps.
- prefer anchors in this order: manifest components > public library api
  (androidx) > string constants > fingerprints into app dex (last resort,
  labelled fragile).
- per manager release: obtain official apk, run anchor check, rebuild
  bundle, run §8 matrix on test account, bump pinned version, update
  bundle. record minutes spent; if drift fixes exceed ~2h twice in a row,
  re-evaluate route (translator vs internal calls) before continuing.
- keep a per-manager notes file in the patch repo: anchors list, flavour
  chosen (fdroid vs standard) and why, rename fallout results, known dead
  features. lessons that generalize get folded back into this template.

## 8. test matrix (test account only, never a real vault)

every patch release, on android 13 (target) and one newer version if
available:

1. register: webauthn.io (or controlled test rp) create via sigil picker
   -> manager unlock -> passkey saved in vault, attestation verifies,
   credential visible in official app / web vault.
2. authenticate: same rp get -> assertion verifies; discoverable
   (empty allow-list) and allow-list forms both.
3. locked vault: query returns generic unlock entry only (inspect bundle:
   no metadata), finish unlocks then completes; wrong password path
   errors loudly, no assertion.
4. cancel: cancel at picker, cancel at manager unlock, cancel at manager
   passkey select — each returns `ERR_USER_CANCELLED` once, fallthrough
   setting honoured, no double ui.
5. fallthrough: no matching passkey -> `ERR_NO_CREDENTIAL` -> google/other
   provider path works untouched; user picks google in picker -> manager
   never launched.
6. logged-out patched app: finish lands in manager login, completes or
   cancels cleanly.
7. trust: rogue test app declaring the sigil action is rejected by
   framework pinning; rogue caller binding the provider service gets no
   ui and a loud error.
8. interop: passkey created in patched app authenticates in official app
   (android 14+ device/emulator) and vice versa; counter/uv flags sane.
9. regression: manager's own autofill + (14+) credential provider still
   work in patched app; official app untouched beside it.

pass = all nine with logcat/bundle evidence attached to the patch release
notes. anything untested is named untested, never implied done.
