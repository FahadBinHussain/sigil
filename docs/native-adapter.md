# Native app adapter — research + design (any app, not Chrome-only)

Date: 2026-12-21, owner scope clarification: sigil must work as a passkey
provider in ANY app on Android 13. One picker, one provider protocol,
transport adapters per surface. Sequence: provider batch first, this design
in parallel, sample-app proof next batch.

## Surfaces on Android 13 (API 33)

1. **Jetpack Credential Manager** — main native path. Passkeys API 28+,
   third-party providers only API 34+, so on 33 the Play-services-backed
   provider (Google Password Manager) answers; no switchboard to register
   into, same gap as Chrome.
   https://developer.android.com/identity/passkeys/architecture
   https://developer.android.com/identity/sign-in/fido2-migration
   Deps: `androidx.credentials:credentials` +
   `androidx.credentials:credentials-play-services-auth`.
2. **GMS FIDO2 API** — legacy: `Fido2ApiClient.getRegisterPendingIntent` /
   `getSignPendingIntent` returning `Task<PendingIntent>`, launched via
   `startIntentSenderForResult`.
   https://developers.google.com/android/reference/com/google/android/gms/fido/fido2/Fido2ApiClient
3. **WebView** (`androidx.webkit` WebAuthn support, bridges to Credential
   Manager) and **Auth Tab/Custom Tab** (lands in Chrome; existing Chrome
   adapter may cover it). Both UNVERIFIED where they surface in-process.
   https://developer.android.com/identity/passkeys/architecture

## Request / response shapes

- CredMan create: `CreatePublicKeyCredentialRequest(requestJson,
  clientDataHash?, preferImmediatelyAvailableCredentials, origin?)`;
  requestJson = WebAuthn creation options (challenge base64url, rp, user,
  pubKeyCredParams, attestation, excludeCredentials, authenticatorSelection).
  Response `CreatePublicKeyCredentialResponse(registrationResponseJson)`,
  public constructor — sigil can construct the return object directly.
  https://developer.android.com/identity/passkeys/create-passkeys.md
  https://developer.android.com/reference/androidx/credentials/CreatePublicKeyCredentialResponse
- CredMan get: `GetPublicKeyCredentialOption(requestJson, clientDataHash?)`
  inside `GetCredentialRequest`; empty allowCredentials = discoverable.
  Response `GetCredentialResponse(PublicKeyCredential(authenticationResponseJson))`.
  Mixed options (password/Google ID) must not be swallowed.
  https://developer.android.com/identity/passkeys/sign-in-with-passkeys.md
- Errors: Create/GetCredentialCancellationException, NoCredentialException,
  CreatePublicKeyCredentialDomException (rpId/assetlinks), interrupted,
  provider-configuration. Cancel behaviour is an explicit user setting
  (fall through to Google vs return cancellation), never silent.
- Conditional/immediate requests (`isConditional`,
  `preferImmediatelyAvailableCredentials`) expect no UI: answer silently only
  on exact match, else fall through immediately, never pop the picker.
- GMS FIDO2: typed options objects (challenge, rp, user, parameters,
  exclude/allow lists), result Intent extra `FIDO2_CREDENTIAL_EXTRA`
  (parcelable GMS PublicKeyCredential; attestation/assertion/error response).
  No `KEY_FIDO2_RESPONSE` constant exists in current reference.
  https://developers.google.com/android/reference/com/google/android/gms/fido/Fido

## App identity / rpId binding (security-critical)

- Digital Asset Links: `https://<rpId>/.well-known/assetlinks.json`, 200,
  application/json, no redirects; relations
  `delegate_permission/common.handle_all_urls` +
  `delegate_permission/common.get_login_creds`, target android_app
  package_name + sha256_cert_fingerprints. Ship both relations (field
  reports say get_login_creds-only can fail GMS validation; UNVERIFIED).
  https://developer.android.com/identity/credential-manager/prerequisites
- Native clientDataJSON origin is `android:apk-key-hash:<unpadded base64url
  SHA-256 of APK signing cert>`, not https. Server allowlists per cert.
  https://developer.android.com/identity/passkeys/architecture
- **Sigil duty:** GMS normally enforces rpId↔app association; bypassing GMS
  moves that check into sigil/provider. Verify calling package + signing
  cert against assetlinks get_login_creds for the requested rpId, fail
  closed. This is the native equivalent of Chrome's origin check.
  https://developer.android.com/identity/sign-in/credential-provider

## Interception design (generalized)

- Vector scope per-app opt-in only, never inject-everywhere by default;
  module also checks package allowlist and logs hook install per app.
- Anchors: public androidx/GMS API classes live in the app APK
  (`androidx.credentials.CredentialManager`, play-services-auth controllers
  `androidx.credentials.playservices.controllers.*` converting requestJson
  to GMS options / BeginSignInRequest passkey JSON; GMS client
  `com.google.android.gms.fido.*`). R8 may rename internal classes in
  third-party apps: discover by dex scan (string constants + signature
  shape), interface-implementation discovery, exact name last. Log every
  candidate found/absent loudly — same lesson as Chrome 151 R8 map
  (docs/chrome-151-map.md).
- Suspend `createCredential/getCredential` compile to Continuation params;
  `*Async` callback variants are the cleaner anchor if used internally
  (UNVERIFIED — check sample dex first).
- Normalize every surface into one internal request:
  `{op, surface, rpId, rpName?, challenge, origin, callingPackage,
  callingCertSha256, user?, algorithms, excludeIds, allowIds,
  userVerification, residentKey, attestation, clientDataHash?}` —
  the same shape the Chrome adapter already feeds the picker/protocol.
- Response per surface: CredMan response JSON constructors; FIDO2 own
  PendingIntent (picker) + GMS PublicKeyCredential parcel (riskiest piece,
  spike it); Chrome existing callback path.
- Google fallthrough: hold original call un-invoked until picker decides;
  no match / user picks Google → invoke original exactly once untouched.
  Label which engine answered (no-fallback rule).

## Test plan (next batch)

- Own sample app in repo: androidx.credentials create+get buttons + legacy
  FIDO2 screen, same test RP.
- Test RP on a domain we control: assetlinks.json (both relations, sample
  package, debug+release fingerprints), WebAuthn server verifying
  attestation/assertion, origins https + apk-key-hash allowlisted.
  webauthn.io cannot serve native tests (assetlinks won't list our sample).
  Official samples: https://github.com/android/identity-samples
- Matrix: scoped+match, scoped+no-match (Google fallthrough), scoped+cancel,
  unscoped (pure Google), conditional/immediate, mixed password+passkey.
- Chrome regression every batch.

## Unverified, spike in order

1. Sample dex: androidx public names intact after R8? suspend→async delegate?
2. Real Google clientDataJSON/response capture on API 33, diff vs sigil-built.
3. FIDO2 PendingIntent substitution + GMS parcel construction from module.
4. get_login_creds-only vs both relations; legacy FIDO2 DAL enforcement.
5. WebView/Auth Tab in-process surface on API 33.

## Implementation (2026-12-21, slice B)

Sample app (`sample-app/`, package `io.github.fahadbinhussain.sigil.sample`)
is a third-party stand-in: Java only, no sigil dependency, only
`androidx.credentials:credentials:1.3.0` +
`credentials-play-services-auth:1.3.0`. Create/get/mixed/immediate buttons
build requestJson in-app against a configurable rpId (default placeholder
test RP `sigil-test.invalid`, reserved .invalid TLD, labelled on screen);
result/error JSON is shown loudly. Manual build dexes a pinned runtime
closure fetched from Google Maven (credentials, play-services-auth/fido,
googleid, auth-base, auth-api-phone, base, basement, tasks, collection,
annotation, kotlin-stdlib, coroutines); fragment/lifecycle/core-ktx that
Gradle would also pull are not dexed — nothing on the passkey path loads
them, and d8 missing-class warnings would name them if that changes.
Gradle files remain canonical.

### Sample dex evidence (dexdump of the built sample APK, unobfuscated)

- 4,079 classes in one classes.dex; 430 `androidx/credentials/**` classes,
  public names intact (no R8 in the sample build — see R8 caveat below).
- `androidx/credentials/CredentialManagerImpl` methods:
  `createCredentialAsync(Context, CreateCredentialRequest,
  CancellationSignal, Executor, CredentialManagerCallback)`,
  `getCredentialAsync(Context, GetCredentialRequest, ...)`,
  `getCredentialAsync(Context, PrepareGetCredentialResponse$PendingGetCredentialHandle, ...)`,
  `prepareGetCredentialAsync(GetCredentialRequest, ...)`,
  `clearCredentialStateAsync(...)`, `createSettingsPendingIntent()`.
- Suspend delegates to async: `CredentialManager.createCredential$suspendImpl`
  bytecode builds a `CredentialManager$createCredential$2$callback$1`
  wrapping the Continuation, then `invoke-interface
  CredentialManager.createCredentialAsync(...)`; same shape for
  `getCredential$suspendImpl` -> `getCredentialAsync`. So hooking the two
  async impl methods covers Kotlin suspend callers too — no Continuation
  handling needed in the module. The callback resumes the continuation
  (result or exception) inside androidx code.
- Play-services controllers present (82 classes under
  `androidx/credentials/playservices/controllers/`):
  `CreatePublicKeyCredential/CredentialProviderCreatePublicKeyCredentialController`
  (`invokePlayServices`, `convertRequestToPlayServices`,
  `convertResponseToCredentialManager`, `handleResponse$..._release`),
  `BeginSignIn/CredentialProviderBeginSignInController`,
  `GetSignInIntent/...`, `CreatePassword/...`, plus
  `CredentialProviderPlayServicesImpl` and `HiddenActivity`. These are the
  Google path; sigil hooks above them and invokes the original untouched
  for fallthrough, so they keep working byte-for-byte.
- Response/exception constructors are public:
  `CreatePublicKeyCredentialResponse(String)`,
  `PublicKeyCredential(String)`, `GetCredentialResponse(Credential)`,
  cancellation/no-credential/interrupted exceptions take a CharSequence.
- R8 caveat: the only consumer keep rule in the play-services-auth AAR is
  `-keep class androidx.credentials.playservices.CredentialProviderPlayServicesImpl`.
  A third-party app built with R8 may rename `CredentialManagerImpl` and
  friends; the module then logs the absent anchor loudly and installs
  nothing (Google untouched). Dex-scan discovery for renamed apps is
  future work, not silently assumed.

### Framework native adapter (as built)

- Gate: Vector scope (per-app opt-in) AND framework allowlist. The module
  hooks `Application#attach` in a scoped non-Chrome app, queries the
  framework over an ordered broadcast (`NativeConfigReceiver`: allowlist,
  test-RP list, cancel behavior), and installs Credential Manager hooks
  only if the package is allowlisted. Default allowlist is test-only: the
  sample package. Settings UI in the framework app edits all three;
  scoped apps pick changes up on next process start (logged).
- Intercept: single passkey create, or get with exactly one passkey
  option. Mixed options, non-passkey creates, immediate
  (`preferImmediatelyAvailableCredentials`) and conditional/prepare flows
  pass through to the original untouched, logged. requestJson is parsed
  strict-and-loud (`NativeRequest`); malformed JSON errors back to the
  app instead of being swallowed.
- Normalization: same SigilProtocol bundle as Chrome, plus
  `surface=native`, `callingPackage`, `callingCertSha256`, raw
  `requestJson`, `dalStatus`, `cancelBehavior`; origin =
  `android:apk-key-hash:<unpadded base64url SHA-256 of calling cert>`.
- Picker/result: module holds the original call un-invoked, launches the
  picker, and receives the outcome on a one-shot token-suffixed
  broadcast. No provider match -> automatic Google fallthrough (original
  invoked exactly once). User picks Google -> same. Cancel -> app
  cancellation by default, or Google fallthrough if the setting says so
  (labelled on the button). App CancellationSignal -> picker closed,
  cancellation callbacked. Provider result -> responseJson built by the
  framework (`registrationResponseJson`/`authenticationResponseJson`)
  and constructed into the androidx response types reflectively.
- DAL: picker fetches `https://<rpId>/.well-known/assetlinks.json` (no
  redirects, 200 + JSON content-type required, size-capped) and verifies
  `get_login_creds` + package + cert fingerprint before querying any
  provider; failure is a loud picker screen with explicit
  return-error / use-Google choices. Bypass exists only for rpIds on the
  labelled test-RP list in settings (default: the placeholder
  `sigil-test.invalid`), bannered in the picker and logged as
  `TEST RP BYPASS`, with `dalStatus=test-bypass` passed to the provider.

### Provider native-origin check (implemented)

Both providers (dummy + bitwarden) now run the shared
`WebAuthn.originAllowed(origin, rpId, surface, dalStatus,
callingCertSha256)` in protocol/ before signing; the native bundle keys
live in `SigilProtocol` with wire values identical to the framework's
`NativeProtocol`. Rules, fail closed with loud `origin_mismatch`:

- Chrome (surface absent or `chrome`): https origin host must match the
  rpId (`originMatchesRpId`), unchanged. A native
  `android:apk-key-hash:` origin is never accepted on this surface.
- Native (surface exactly `native`): origin accepted ONLY when
  `dalStatus` is exactly `verified` or exactly `test-bypass` (labelled
  test RP) AND origin equals `android:apk-key-hash:` + unpadded
  base64url of the `callingCertSha256` fingerprint bytes.
  `callingCertSha256` is itself SHA-256(calling cert) in colon-hex, so
  that expected origin is the same string the framework builds as
  base64url(SHA-256(cert)) — it is not hashed a second time. Missing or
  failed DAL, malformed/mismatched fingerprint, padded or suffixed
  origin, https origin on the native surface, unknown surface: refused.
- The accepted origin string goes into clientDataJSON verbatim, never
  rewritten. Provider finish screens show surface + dalStatus (with a
  TEST RP BYPASS label under test-bypass) and log the accepted native
  origin; test-bypass signing is logged as a warning.
- Unit matrix in protocol `WebAuthnTest` (accept/reject per surface,
  dalStatus, fingerprint, origin spelling; clientDataJSON verbatim).

### Unproven (phone test next)

- Unproven on device: hook install in the sample, config broadcast,
  picker round-trip, end-to-end native create/get signing, Google
  fallthrough from the sample, mixed/immediate passthrough, DAL fetch
  against a real test RP, R8-renamed apps, clientDataHash-supplying
  apps, GMS FIDO2 legacy surface, WebView/Auth Tab surfaces.
