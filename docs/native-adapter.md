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
