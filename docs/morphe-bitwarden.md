# morphe bitwarden — feasibility + design

date: 2026-12-21. direction (fahad): patched official bitwarden android app
implements the sigil provider protocol on android 13, reusing its own
vault/unlock/passkey code. the separate provider (`provider-bitwarden/`)
stays the reference implementation. framework/protocol/picker/adapters stay
manager-agnostic in this repo; the patch is the first user of
`docs/morphe-provider-template.md`.

verdict: feasible, and the cleanest route is not calling bitwarden internals
at all — the injected code synthesizes the same credential-manager request
the system would send on android 14+, launches bitwarden's own provider
trampoline activity inside the patched app, and translates its result back
into sigil bundle fields. unlock ui, biometric, passkey picker, sdk signing
and cipher save all stay bitwarden's own code, untouched. two things are
unverified until a spike build runs (request-extra construction on api 33,
result-extra parsing); both fail loudly if wrong, neither needs a fallback
engine. details + proof below.

## 1. bitwarden android — what actually exists (verified 2026-12-21)

- repo is `bitwarden/android` (password manager + authenticator, kotlin,
  compose, hilt). `bitwarden/mobile` is archived/retired (maui/xamarin) —
  old search results showing c# `CredentialProviderService.cs` are that dead
  repo, ignore them.
- licence GPL-3.0 (repo api). latest release `v2026.12.0-bwpm`
  "Password Manager 2026.12.0 (22118)", published 2026-12-11.
- package `com.x8bit.bitwarden` (`app/build.gradle.kts` applicationId),
  minSdk 29, target/compile 37 (`gradle/libs.versions.toml`), so api 33 is
  a supported runtime; only the credential-provider surface is gated 34+.
- flavours: `standard` (google billing/firebase fcm+crashlytics/mlkit/play
  review) and `fdroid` (none of those). release/beta builds minify+shrink
  (R8 on). debug/beta get `.dev`/`.beta` applicationId suffixes.
- modules (`settings.gradle.kts`): `:app :authenticator :authenticatorbridge
  :core :cxf :data :network :ui :annotation :testharness`. building from
  source needs a github packages token for the bitwarden sdk maven repo —
  irrelevant for patching a released apk, relevant if anyone proposes
  building bitwarden ourselves (don't; patch the official apk).
- credential provider service:
  `app/src/main/kotlin/com/x8bit/bitwarden/data/credentials/BitwardenCredentialProviderService.kt`
  — `@RequiresApi(34) @Keep @AndroidEntryPoint`, extends
  `androidx.credentials.provider.CredentialProviderService`, delegates
  everything to injected `CredentialProviderProcessor`
  (`data/credentials/processor/CredentialProviderProcessorImpl.kt`).
- manifest declaration keeps the legacy xamarin class name
  `com.x8bit.bitwarden.Autofill.CredentialProviderService`
  (`android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE`, meta-data
  `@xml/provider` declaring password + public-key capabilities), mapped to
  the real class via `BitwardenLegacyAppComponents.kt` /
  `BitwardenAppComponentFactory`. same legacy-name pattern for autofill
  (`com.x8bit.bitwarden.Autofill.AutofillService`, BIND_AUTOFILL_SERVICE)
  and accessibility. consequence: those component names are load-bearing
  identity, a patch must not rename them.
- begin-get behaviour (`CredentialProviderProcessorImpl.processGetCredentialRequest`):
  no active user -> error; vault locked
  (`!userState.activeAccount.isVaultUnlocked`, from `AuthRepository.userStateFlow`)
  -> returns exactly one `AuthenticationAction` "unlock" pending intent,
  zero credential metadata; unlocked -> `BitwardenCredentialManager.getCredentialEntries(...)`.
  this is exactly the locked-vault behaviour sigil wants — bitwarden
  already implements it for the system, we mirror it.
- finish flow: entries carry pending intents built by
  `data/credentials/manager/CredentialManagerPendingIntentManagerImpl.kt`
  (actions `...credentials.ACTION_GET_PASSKEY` / `ACTION_CREATE_PASSKEY` /
  `ACTION_UNLOCK_ACCOUNT`, extras userId/credentialId/cipherId/
  uvPerformedDuringUnlock) targeting
  `app/src/main/kotlin/com/x8bit/bitwarden/CredentialProviderActivity.kt`
  — exported=false translucent trampoline. it parses the intent in
  `CredentialProviderViewModel` via
  `data/credentials/util/CredentialProviderIntentUtils.kt`
  (`PendingIntentHandler.retrieveProviderGetCredentialRequest` /
  `retrieveProviderCreateCredentialRequest` + the extras above), parks the
  request in singleton `CredentialProviderRequestManagerImpl`
  (atomic get-and-clear), launches `MainActivity` for result; main ui does
  unlock (incl. biometric — `ui/.../vaultunlock/VaultUnlockScreen.kt`,
  `BiometricsManager`/`BiometricsEncryptionManager`) and passkey
  select/create, then `ui/credentials/manager/CredentialProviderCompletionManagerImpl.kt`
  writes the result with `PendingIntentHandler.setGetCredentialResponse` /
  `setCreateCredentialResponse` (or exception variants), `setResult(OK)`,
  `finish()`. trampoline forwards result code+data to its caller.
- sign/create core is the rust sdk, not kotlin:
  `data/vault/datasource/sdk/VaultSdkSource.kt`
  `registerFido2Credential(RegisterFido2CredentialRequest, Fido2CredentialStore)`
  / `authenticateFido2Credential(AuthenticateFido2CredentialRequest, Fido2CredentialStore)`
  returning `PublicKeyCredentialAuthenticatorAttestation/AssertionResponse`;
  store impl `data/vault/datasource/sdk/model/Fido2CredentialStoreImpl.kt`
  (+ search/registration/authentication user-interface impls beside it)
  persists the fido2 cipher through the vault repository. facade:
  `data/credentials/manager/BitwardenCredentialManager.kt`
  (`registerFido2Credential`, `authenticateFido2Credential`,
  `getCredentialEntries`, `getUserVerificationRequirement`,
  `hasAuthenticationAttemptsRemaining`). decrypt of the fido2 cipher fields
  happens inside the sdk after crypto init — there is no kotlin
  "decrypt keyValue and sign" function to hook, and we don't need one.
- aaguid: no aaguid constant found in `bitwarden/android` or `bitwarden/sdk`
  code search — it lives inside the sdk's attestation. whatever the patched
  app produces is bitwarden's real attestation identity (see §3).

## 2. morphe patch system — local evidence

local clones exist, no need to guess: `~/workspace/morphe-patches-ytm`
(fork `FahadBinHussain/morphe-patches`, bundle v2.10.0),
`~/workspace/okish-morphe-patches` (fork of byehi98, v1.56.0),
`~/workspace/anacreon-site` (private hosting). conventions from memory +
anacreon readme: one source only per app, private fork, paid-unlock patches
never public, bundle icon is fahad's avatar never upstream's, upstream-able
patches go as prs to that project's fork, fork bundles keep upstream name.

mechanics proven in those trees:

- patch dsl `app.morphe.patcher.patch.patch { }` with `Compatibility`
  (package + pinned versions), options, `extendWith("extensions/<x>.mpe")`
  to merge an extension dex into the apk (e.g. lyrics/assistant patches),
  `resourceXml("AndroidManifest.xml")` for manifest edits (clone,
  debugging, cert-pinning, lyrics patches all do this).
- extensions are plain java modules under `extensions/<name>/src/main/java`
  compiled to `.mpe` and merged — injected classes keep their own names,
  they are not R8-renamed by the target app.
- clone/rename exists: `patches/all/misc/clone/CloneAppPatch.kt` rewrites
  manifest package + authorities etc. (hard-forked from revanced
  change-package-name). renaming is a solved, if sharp-edged, operation.
- distribution: `patches-bundle.json` + `.mpp` release asset; morphe
  manager adds the bundle url as a source and auto-updates. anacreon serves
  private bundles from a secret path, static files only.

## 3. injection design

patch = one compatibility entry (`com.x8bit.bitwarden`, pinned versions),
one extension dex, one manifest resource patch. nothing in bitwarden's own
dex is modified in v1 — no fingerprints into R8-renamed internals, which is
what makes this survive bitwarden releases better than a typical patch.

injected extension (own package, e.g. `io.github.fahadbinhussain.sigil.morphe.bitwarden`):

1. `SigilProviderService` — exported service, intent-filter
   `SigilProtocol.ACTION_PROVIDER_SERVICE`, implements `ISigilProvider`
   (`beginGetCredential` / `beginCreateCredential`, bundle in/out).
   the aidl stub + `SigilProtocol` constants are compiled into the
   extension from this repo's protocol sources (source copy at patch build
   time, version-stamped; protocol stays defined here).
2. `SigilFinishActivity` — exported, intent-filters `ACTION_FINISH_GET` /
   `ACTION_FINISH_CREATE`, translucent, excludeFromRecents. receives the
   sigil request bundle, drives bitwarden's own flow, returns sigil result
   bundle as activity result.
3. caller verification helper (see trust below).

query phase (service, no ui, fast, metadata-only):

- v1 returns exactly one entry for both ops: type passkey, title
  "bitwarden", subtitle "unlock" (get) / account-neutral label (create).
  no rp matching, no credential ids, no user names — because reading vault
  state from injected code means reflecting into hilt/R8 internals
  (`AuthRepository.userStateFlow`), which is the fragile path we are
  avoiding. locked and unlocked look identical from outside: zero metadata
  leak, stronger than the system flow (which lists entries when unlocked).
- cost, stated loud: picker shows bitwarden even when no passkey exists for
  that rp; finish then lands in bitwarden's own ui which shows no match /
  user cancels -> sigil gets `ERR_NO_CREDENTIAL`/`ERR_USER_CANCELLED` and
  falls through per framework rules. acceptable v1; v2 option is a
  fingerprint-anchored read of `isVaultUnlocked` + entry list only if fahad
  wants pre-filtering, labelled as the fragile 2nd method.
- not-logged-in state is indistinguishable in query (same single entry);
  finish surfaces bitwarden's login/unlock ui, which is correct behaviour
  for a fresh patched install.

finish phase (activity):

1. verify caller (below), parse bundle: operation, rpId, rpName, origin,
   challenge, clientDataHash, userVerification, allow/exclude credential
   ids, user id/name/displayName, algorithms, entryId.
2. build the webauthn options json the system would have delivered
   (creation/get options from bundle fields) and construct the androidx
   provider request objects (`BeginCreatePublicKeyCredentialRequest` /
   `BeginGetPublicKeyCredentialRequest` — public androidx classes already
   shipped in the apk for its 34+ provider; `BeginGetCredentialRequest.asBundle`
   is already used by bitwarden's own processor). put the request bundle +
   bitwarden's own extras (userId unknown to us — see unverified) into an
   intent with action `ACTION_GET_PASSKEY`/`ACTION_CREATE_PASSKEY`,
   explicit component `CredentialProviderActivity` (same app, exported=false
   is fine), `startActivityForResult`.
3. bitwarden does everything real: unlock screen (master password /
   biometric / pin per user settings), account select, passkey select or
   create-with-cipher-save, uv, sdk sign/register, counter handling.
4. on result, parse the `PendingIntentHandler` response extras
   (public-key credential response json / exception), map to sigil result
   fields: credentialId, clientDataJson, authenticatorData, signature,
   userHandle (get) / attestationObject (create); exceptions map to
   `ERR_USER_CANCELLED` / `ERR_NO_CREDENTIAL` / `ERR_INTERNAL` with the
   original message preserved. `setResult` + finish. keys never leave the
   patched app process — same guarantee as the reference provider.

bundle -> bitwarden mapping is therefore json-shaped, not model-shaped:
sigil bundle fields become standard webauthn options json; bitwarden's
existing parser/sdk consume it. no `CipherView`/sdk model construction in
injected code. origin: pass through the framework-supplied origin
(https origin for chrome, `android:apk-key-hash:...` for native) — the
provider request carries an origin field on 34+; whether bitwarden's flow
honours a synthesized origin on api 33 is part of the spike (it must, or
clientDataJSON origin will be wrong and rps reject; if bitwarden derives
origin from calling package instead, native-app requests need the
apk-key-hash form verified per surface).

aaguid/attestation: created passkeys carry bitwarden sdk's real aaguid and
attestation shape — different from the reference provider's sigil aaguid,
and that is correct/honest here: the authenticator really is bitwarden.
consequence: passkeys created via patched app are indistinguishable from
official-app passkeys and work in official app on android 14+ and vice
versa (same vault cipher). that interop is the whole point of this route.

trust, both directions:

- framework -> provider: picker already discovers by action; add cert
  pinning — sigil settings records the patched app's package + signing cert
  sha-256 on first user-confirmed pairing, refuses changed cert loudly.
  any app can declare the sigil action, so discovery alone is not trust.
- provider -> framework: service/activity check calling uid's package is
  the sigil framework package and its cert matches the pin baked/confirmed
  at patch-build or first-run pairing; reject otherwise with
  `ERR_ORIGIN_MISMATCH`-class loud error, no ui shown. a random app must
  not be able to drive unlock prompts or harvest assertions.
- signature-permission shortcut: if the patched apk is signed with the
  same key as sigil framework, a `signature`-level permission + 
  `checkSignatures` gives this for free. morphe signs with the user's
  keystore; whether that is the sigil key is fahad's decision (see §5).
  cert-pin allowlist works regardless and is the default design.

## 4. risks, loud

- signature change: patched apk is not signed by bitwarden. same package
  name = cannot install over official (signature mismatch); installing
  requires uninstalling official first = its data (logged-in vault,
  biometric enrollment, autofill selection) gone. NEVER uninstall/wipe
  fahad's real bitwarden without his explicit yes. recommended: rename
  package (clone patch) so patched installs side-by-side, official stays
  untouched as the known-good vault; user logs in fresh in patched app.
- package rename fallout: autofill service identity is per-package — user
  re-selects patched app in settings if wanted (official can stay the
  autofill provider; sigil path doesn't need autofill). credential-provider
  identity on android 14+ likewise separate entry. app-links/deep-link
  verification, `assetlinks` relations naming `com.x8bit.bitwarden`, and
  any rp allowlist keyed to bitwarden's cert do not transfer — passkey
  rp binding itself is vault-side and unaffected. biometric keystore keys
  are per-install; fresh enrollment in patched app. two bitwardens = two
  syncing clients, both fine server-side, but unlock timeout/biometric
  settings are per app and must be set again.
- push: `standard` flavour carries firebase; renamed package + foreign
  signature breaks fcm registration against bitwarden's google-services
  config (and play integrity / billing / play review). login-approval push
  and sync push may silently not arrive in patched app — sync still works
  on open/manual. `fdroid` flavour has no firebase at all and is the
  cleaner patch base if its apk is obtainable for the pinned version;
  otherwise standard with push-dead labelled in the patch description, no
  silent pretence.
- play integrity/safetynet: patched app will not pass integrity as
  bitwarden; anything server-side gated on it (none known for core vault
  sync/login — unverified) would fail. vaultwarden/self-hosted unaffected.
- version pinning + R8 drift: v1 touches no bitwarden dex, only manifest +
  added dex + public androidx api + two component/action names
  (`CredentialProviderActivity`, `ACTION_*_PASSKEY`) and extras keys. those
  names can still change per release; compatibility pins exact versions,
  patch build verifies the anchor strings exist in the target apk and
  fails loudly otherwise. each bitwarden release = re-verify anchors,
  re-run test matrix, bump pinned version. budget ~30-60 min per release
  if anchors hold.
- api 33 specifics: androidx credentials provider classes ship in the apk
  (minSdk 29) but bitwarden's service is `@RequiresApi(34)`; the trampoline
  activity and completion manager have no such gate seen in source, and an
  `...UnsupportedApiImpl` completion variant exists — which impl hilt binds
  on api 33 must be checked in the spike; if completion is stubbed below
  34, finish result never arrives and route b (below) is needed. this is
  the single biggest unknown.
- route b (only if spike kills route a): injected code reflectively
  resolves hilt entry points to `BitwardenCredentialManager` /
  `VaultRepository` and calls register/authenticate directly, hosting its
  own unlock handoff via main activity deep link. R8-renamed, suspend
  functions, state flows — materially more fragile per release. labelled
  2nd method, never silent.
- licence: bitwarden android is GPL-3.0. patch source (our extension +
  patch code) can be published under GPL-3.0; distributing a patched apk
  is conveying a derivative — source offer + licence notices required, and
  bitwarden trademark (name/logo) is not GPL-granted. personal use on own
  device: no distribution, no obligation triggered. safest shape, matching
  existing convention: private fork + anacreon private bundle, patched apk
  never published. sigil repo itself stays clean-room (this doc cites
  paths/facts only, no copied code — same rule as provider-bitwarden.md).
- account safety: patched app holds a real vault session. it is only as
  trustworthy as the patch build chain (morphe manager + our bundle +
  signing key). keep bundle private, signing key in vault, never commit.

## 5. feasibility verdict + first slice

feasible: yes, route a, pending two spike checks. patch size estimate:
extension ~600-1000 lines java (service, finish activity, json build/parse,
caller verify), patch kotlin ~150 lines (compatibility, extendWith,
manifest resource patch, anchor verification), no bitwarden dex edits.
smaller than the reference provider because vault/crypto/ui are reused.

first build slice, in order:

1. spike 0 (no patch yet): unpack pinned official apk, confirm anchors:
   `CredentialProviderActivity` + action strings + extras keys in dex,
   androidx provider classes present, which completion-manager impl binds
   on api 33 (hilt module conditions), `BeginGetPublicKeyCredentialRequest`
   constructor shape in shipped androidx version.
2. extension skeleton: service returning the single unlock entry, finish
   activity that only logs bundle + launches trampoline with synthesized
   get request for a test rp; install renamed side-by-side on a test
   profile/device, log in with test account only.
3. prove get: webauthn.io authenticate via sigil picker -> bitwarden unlock
   -> assertion returned, signature verifies. then create similarly.
4. caller verification + cert pinning both ways; cancel/no-match mapping;
   locked vs unlocked vs logged-out matrix.
5. bundle it private (anacreon), pin version, write per-release checklist
   into the patch repo.

decisions for fahad:

1. package rename side-by-side (recommended) vs replace official
   (uninstall official, data loss — needs explicit yes, not recommended).
2. distribution private only via anacreon (recommended) vs public patch
   source under GPL-3.0 (apk still never published).
3. patch base flavour: fdroid (no push, cleaner) vs standard (push dead
   anyway after rename).
4. signing: same key as sigil framework (signature permission trust) vs
   separate morphe keystore + cert pinning.
5. query pre-filtering v2 (fragile internal read) — skip unless picker
   noise actually hurts.

sources: github api `bitwarden/android` (licence, releases, code search,
raw files cited by path above), local clones `morphe-patches-ytm`,
`okish-morphe-patches`, `anacreon-site`, this repo's protocol +
`docs/provider-bitwarden.md`. unverified items are named in-line; nothing
here was tested on a phone.

## 6. spike 0 results — api 33 completion-manager binding (2026-12-21)

verdict: **route a as designed in §3 (no bitwarden dex edits) is dead on
api 33.** two independent api-34 gates sit in front of completion, either
one alone kills it. route b (reflective internal calls) is **not** the
next step yet: a route a' — same translator pattern plus fingerprint
patches flipping exactly those two gates — is viable on paper and
materially less fragile than route b. a' is unproven on a device; spike 1
must prove it before any of §3 is built on it. evidence below is from the
shipped apk dex, cross-checked against source at the same tag.

### apk under test

- official source only: github `bitwarden/android` release
  `v2026.12.0-bwpm`, asset `com.x8bit.bitwarden-fdroid.apk` (fdroid
  flavour exists upstream, no mirror needed), 100,464,191 bytes.
- sha256 `d48b2ac731fa540de33a87e2949951985644cde3f49feb66c64e8886861a859a`
  — matches both the release asset digest and the published
  `com.x8bit.bitwarden-fdroid.apk-sha256.txt`.
- aapt badging: package `com.x8bit.bitwarden`, versionCode 22118,
  versionName 2026.12.0, minSdk 29, target/compile 37. two dex files
  (7.79 MB + 6.58 MB), r8 minified: internal class names renamed
  (`CredentialProviderCompletionManager` does not appear in dex at all),
  manifest components and string constants kept.
- `META-INF/androidx.credentials_credentials.version` = 1.6.0, but the
  `androidx.credentials.provider.*` classes themselves are r8-renamed in
  the shipped dex (only `providerevents` keeps its names). §3's "public
  androidx classes already shipped in the apk" is therefore wrong as
  stated: injected code cannot reference
  `BeginGetPublicKeyCredentialRequest`/`PendingIntentHandler` by name in
  the target process. the bundle **keys** survive as strings (below), so
  the extension must either bundle its own androidx-credentials 1.6.0
  copy (no name collision — bitwarden's copy is renamed) or build/read
  the raw bundles itself.

### gate 1 — intent parsing returns null below 34 (before completion)

- source (`data/credentials/util/CredentialProviderIntentUtils.kt`): all
  four parsers — `getCreateCredentialRequestOrNull`,
  `getFido2AssertionRequestOrNull`, `getProviderGetPasswordRequestOrNull`,
  `getGetCredentialsRequestOrNull` — start with
  `if (!isBuildVersionAtLeast(UPSIDE_DOWN_CAKE)) return null`, before
  `PendingIntentHandler.retrieve*` is ever called.
- dex: the four parsers are inlined into the viewmodel,
  `Lu12.a(Landroid/content/Intent;)V` (superclass `BaseViewModel`,
  referenced from `CredentialProviderActivity.onCreate/onNewIntent`).
  it contains one `const/16 v2, 34` reused by four
  `invoke-static AndroidBuildUtilsKt.isBuildVersionAtLeast(I)Z` +
  `if-eqz` skip-branch pairs (that helper name is kept unrenamed, and is
  just `Build.VERSION.SDK_INT >= version`). on api 33 every parser is
  skipped, no pending request is parked, and the trampoline launches
  `MainActivity` as a plain launch. synthesized extras never reach
  bitwarden's credential flow at all.
- inside each parser, the androidx retrieve itself is bundle-shaped and
  api-33-safe: `sget SDK_INT; if-lt 34` skips the framework path and
  falls to `getBundleExtra("android.service.credentials.extra.CREATE_CREDENTIAL_REQUEST")`
  (resp. `GET_CREDENTIAL_REQUEST`, `BEGIN_GET_CREDENTIAL_REQUEST`),
  parsed from the androidx bundle inside. so the wire format works on
  33 — only bitwarden's own gate refuses it. note the same `v2=34`
  register feeds both the gate and this framework-vs-bundle compare:
  patching the constant down would wrongly take the framework path on
  33 (`android.service.credentials.*` classes do not exist there). a'
  must patch the four `if-eqz` gate branches, not the constant.

### gate 2 — completion manager binds to the no-op stub below 34

- correction to §1/§4: the completion manager is **not** hilt-bound.
  `CredentialProviderModule` (hilt, `SingletonComponent`) provides the
  processor/manager/pending-intent-manager/request-manager with no
  api-34 condition (processor provider is `@RequiresApi(S)`, annotation
  only). completion is a compose `CompositionLocal`:
  `LocalManagerProvider.createCredentialProviderCompletionManager(activity)`
  returns `CredentialProviderCompletionManagerUnsupportedApiImpl` when
  `!isBuildVersionAtLeast(UPSIDE_DOWN_CAKE)`, else
  `CredentialProviderCompletionManagerImpl(activity)`.
- dex (`classes2.dex`): interface `Le12;` with four methods
  `a/b/c/d` (create/assert/password/begin-get results, renamed model
  params). `Lf12;` implements it, holds an `Activity` field, and all
  four methods call `Activity.setResult` + `finish` — the real impl.
  `Lg12;` implements the same interface as a singleton object whose
  four methods are each a single `return-void` — the unsupported stub,
  confirmed in shipped code, not just source. binding site `Lox4.a`
  (the `LocalManagerProvider` composable, `Le12;` parameter):
  `const/16 v12, 34; invoke-static isBuildVersionAtLeast; if-nez` →
  `new-instance Lf12;(activity)`, else `sget-object Lg12;->a`. on api
  33 the stub is bound: even if a flow somehow reached a completion
  call, it would return silently — no `setResult`, no `finish`, caller
  hangs until timeout. this is exactly the §4 "biggest unknown", now
  resolved against route a.
- the real impl is itself api-33-safe at the bundle level: each method
  checks `SDK_INT` and below 34 writes a plain `Bundle` under
  `android.service.credentials.extra.GET_CREDENTIAL_RESPONSE` /
  `CREATE_CREDENTIAL_RESPONSE` (exception variants likewise), with
  androidx keys inside (`androidx.credentials.provider.extra.EXTRA_CREDENTIAL_TYPE/DATA`,
  `androidx.credentials.BUNDLE_KEY_AUTHENTICATION_RESPONSE_JSON`,
  `BUNDLE_KEY_REGISTRATION_RESPONSE_JSON`,
  `CREATE_CREDENTIAL_EXCEPTION_TYPE/MESSAGE`). an extension can parse
  that result on 33 with its own androidx copy or raw bundle reads.

### trampoline, pending intents, extras contract

- manifest (binary, aapt xmltree): `.CredentialProviderActivity`
  `exported=false`, `launchMode=singleTop` (0x1), translucent theme,
  intent-filter actions `...credentials.ACTION_CREATE_PASSKEY`,
  `ACTION_GET_PASSKEY`, `ACTION_CREATE_PASSWORD`, `ACTION_GET_PASSWORD`,
  `ACTION_UNLOCK_ACCOUNT`. same-app explicit launch from injected code
  is fine; nothing external can drive it.
- `CredentialManagerPendingIntentManagerImpl` builds explicit-component
  pending intents to that activity with those actions (dex anchors:
  `Lzq0.i` = get-passkey, `Lj12.invokeSuspend` = create-passkey/password,
  unlock action string in `BitwardenCredentialProviderService.onBeginGetCredentialRequest`).
  extras are plain strings: `user_id`, `credential_id`, `cipher_id`,
  `uv_performed_during_unlock`.
- required extras are a second, independent problem for §3: create
  requires `user_id`; get-passkey requires `user_id` + `credential_id`
  + `cipher_id`; unlock/begin-get requires `user_id` + a begin-get
  bundle. injected code knows none of these pre-unlock. `user_id`
  sourcing is an open spike-1 question (on-disk `UserStateJson` has
  `activeUserId`; storage location/encryption unverified — do not
  assume readable). get-passkey cannot be synthesized directly at all
  without `cipher_id`; the only shaped path is the two-hop unlock flow
  (begin-get → unlock ui → `completeProviderGetCredentialsRequest`
  returns entries with their own pending intents → drive the chosen
  entry's pending intent), which the extension would have to conduct
  itself. §3's single-launch finish design does not survive this.

### provider service + class loading on api 33

- manifest declares legacy `com.x8bit.bitwarden.Autofill.CredentialProviderService`,
  `exported=true`, `enabled=true`,
  `permission=android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE`,
  meta-data `android.credentials.provider` → `@xml/provider`. no
  api-level `enabled` gating in the manifest; minSdk 29 means it
  installs on 33 and the system simply never binds it (no credential
  manager service framework pre-34).
- `BitwardenAppComponentFactory.instantiateServiceCompat` (kept name,
  dex-verified) throws `UnsupportedOperationException("The CredentialProviderService requires API 34 or higher.")`
  for that component below 34, so
  `BitwardenCredentialProviderService` (`@RequiresApi(34) @Keep`, name
  kept in dex) is never instantiated or class-loaded in normal api-33
  operation. trampoline/viewmodel/completion classes carry no
  framework credential types in their signatures (intent/activity/
  renamed androidx types only), so loading them on 33 is safe; the
  framework-vs-bundle branches inside androidx code are `SDK_INT`-
  guarded as shown above.

### route a' shape (spike 1 candidate, not yet proven)

1. fingerprint patch `Lu12.a`-equivalent: neutralize the four
   `isBuildVersionAtLeast(34)` gate branches in the intent parsers.
   anchors: kept helper name `AndroidBuildUtilsKt.isBuildVersionAtLeast`,
   adjacent `const/16 34`, and the strings `uv_performed_during_unlock`
   / `user_id` / `cipher_id` / `credential_id` in the same method.
   other `const 34` + helper sites exist (tiles, authenticator bridge),
   so the fingerprint must include that context and fail loudly unless
   it matches exactly one method.
2. fingerprint patch the `Lox4.a`-equivalent binding: force the
   real-impl branch. anchors: `const/16 34` + helper call immediately
   before a singleton-vs-`new Impl(Activity)` choice where both types
   implement one 4-method interface and the singleton's methods are
   bare `return-void`.
3. extension bundles androidx-credentials 1.6.0 (pinned to the target's
   version, anchor-checked per release) or speaks raw bundles; drives
   create directly and get via the two-hop unlock flow; `user_id`
   sourcing solved and named before building.
4. everything else in §3 (caller verification, cert pinning, rename
   side-by-side, private bundle) stands unchanged.

if spike 1 shows the gates flip cleanly and a test-account create/get
completes on api 33, a' replaces route a and route b stays shelved. if
the fingerprint anchors prove unstable or `user_id` cannot be sourced
without reflective internals, that is the point where route b (or
stopping) gets decided — with this evidence, not by guessing.
