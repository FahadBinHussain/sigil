# Android 13 generalized passkey credential-provider framework — plan

Date: 2026-12-20, revised same day per owner correction: **generalized, no hardcoding.**
No relation to any single site, and not hardcoded to any single password manager.
Scope clarified by owner 2026-12-21: **not Chrome-only — any app.** Sigil must work as a
passkey provider for native Android apps too (Jetpack Credential Manager and GMS FIDO2
request paths), not just browser WebAuthn. One picker, one provider protocol, transport
adapters per surface (Chrome WebAuthn, native Credential Manager, GMS FIDO2); Vector scope
is per-app opt-in, never inject-everywhere by default.
Status: spike complete 2026-12-21 (v0.1.4-spike, all 5 on-device tests PASS in Chrome 151);
post-spike phase = real provider integration + native-app adapter design.

## ELI5 summary

Think of a passkey login like a locked door. The website asks: "prove you hold the private
key." Something on the phone must answer. That "something" is called a **credential provider**
— usually a password-manager app. On Android 14+, Android itself runs a switchboard
(Credential Manager): when a site asks for a passkey, Android asks every installed password
manager "who has a key for this site?", shows the user a picker, and the chosen manager signs.
Any password manager can plug in. On Android 13 that switchboard does not exist. Chrome talks
only to Google Play services, so only Google Password Manager can ever answer, no matter which
other password managers are installed.

**Goal of this plan: build that switchboard for Android 13, generalized the same way Android 14
does it** — a framework any password-manager app can plug into as a passkey provider, next to
Google Password Manager, with no provider hardcoded and no site hardcoded. Vaultwarden/Bitwarden
is just one example of a provider that could plug in; the framework itself knows nothing about
any specific manager or website.

**Classification: a Vector (LSPosed) interception module + a framework (switchboard) app +
a provider protocol that password-manager apps implement.** It is not a Morphe-style patch
(no single app owns the missing system service, so there is nothing to patch), not a plain app
(Android 13 gives apps no provider registration API — an app alone is never asked), and a
Magisk backport of Android 14's Credential Manager is the worst route (section 3c).

How it would work, in one breath: the Vector module hooks the passkey request path —
Chrome's WebAuthn path in the browser, and the androidx.credentials / GMS FIDO2 client
paths inside native apps (per-app opt-in scope) — before the request disappears into
Play services, normalizes it into one internal protocol, and hands it to our framework app
instead of (or alongside) Google. The framework asks every registered provider app "do you
have a credential for this site?" — metadata only, no keys move. The user picks from a
system-like picker sheet. The chosen provider app then does its own unlock + biometric check
and signs inside its own process; the private key never leaves the provider. The framework
returns the signed assertion to Chrome through the callback Chrome already expects. If no
third-party provider matches, the request falls through to Google Password Manager untouched,
so existing Google passkeys keep working exactly as today.

Honest bottom line: nobody has built this (section 0 sweep). It is a real framework project,
not a tweak: spike 1–2 days, framework MVP 3–5 weeks, hardening/general release 3–6 more
weeks, plus maintenance on Chrome updates. One honest line on scope: any single app's login
problem can be solved cheaper (e.g. an authenticator-code option); the goal here is the
generalized provider capability itself, which is why the effort is sized as a framework.

## 0. Existing solutions sweep (done first, 2026-12-20)

Searched: GitHub repos/issues (LSPosed/Vector modules, Magisk modules, credential-provider
projects, FIDO2 authenticators, password-manager trackers), LSPosed module repo, XDA,
Reddit/forum threads via web search, vendor docs. Verdict up front: **nobody has shipped a
third-party passkey provider, or a provider framework, for Android 13.** The gap is real.
Ready-made workarounds that exist today are in Appendix A — they are not part of this design.

### Exists, maintained, but does NOT solve Android 13

- **Bitwarden Android app** — passkey provider only on Android 14+; documented, no pre-14 path.
  https://bwmarketingsite.z13.web.core.windows.net/help/storing-passkeys/
- **Keyguard** (AChep/keyguard-app, very active, Bitwarden/KeePass client) — passkey provider
  requires "Android 14 or later, on a device with credential provider support."
  https://keyguard.dev/docs/passkey-provider/
- **Authnkey** (mimi89999/Authnkey, active) — credential provider for *hardware* security keys
  (NFC/USB). Still a CredentialProviderService, so Android 14+; also needs a physical key.
  https://github.com/mimi89999/Authnkey
- **HyperPasskey** (Howard20181/HyperPasskey, LSPosed module, active) — fixes HyperOS provider
  routing; requires Android 14+ HyperOS. Repairs the switchboard, does not create one.
  https://modules.lsposed.org/module/io.github.howard20181.hyperpasskey/
- **hibreak-credentialmanager** (Magisk module) — declares the missing
  `android.software.credentials` feature on an Android 14 ROM that already shipped all
  components. Backports nothing; gates on API 34+. https://git.jules.my/repos/hibreak-credentialmanager
- **Open Passkey Authenticator / Passchain / Password Store (Passkey Edition)** — open-source
  credential providers; all plug into Credential Manager, so Android 14+ in practice despite
  one listing claiming "Android 13 or later" (that claim is unverified and contradicts the
  platform API). https://www.wares.gg/apps/open-passkey-authenticator

### Exists but dead / wrong direction

- **paulo-raca/android-fido-authenticator** — phone as NFC/BLE roaming authenticator for other
  devices; last push 2022. Wrong direction (same problem as caBLE, section 3e).
  https://github.com/paulo-raca/android-fido-authenticator
- **Claviger** — Vaultwarden-compatible client with MAIN-world `navigator.credentials`
  interception in its browser extension; useful reference for interception design (route 3g),
  not an Android 13 provider. https://github.com/xiaolai/claviger

### Truly missing piece

A switchboard on Android 13 that lets any non-Google password manager answer passkey requests.
Every provider project targets the Android 14 Credential Manager API; every root module
repairs Android 14 routing. Nobody hooks Chrome's pre-14 Play-services FIDO path, and nobody
has defined a provider protocol for API 33. That is the gap sections 2–6 address.
Fork/extend candidates if building: Keyguard's passkey signing code as reference for a
reference provider (custom source licence — check before reuse), Claviger's interception
design, HyperPasskey as LSPosed module structure reference. From-scratch: the Chrome hook,
the framework app, and the protocol.

## 1. How the flow works: Android 13 vs Android 14+

### Android 14+ (API 34+): Credential Manager switchboard

- Credential Manager is a set of platform APIs introduced in Android 14. When invoked, the
  system aggregates credentials from all credential providers installed on the device.
  Source: https://developer.android.com/identity/sign-in/credential-provider
- A provider app declares a service extending `CredentialProviderService` with the
  `android.service.credentials.CredentialProviderService` intent action and a capabilities XML
  (`TYPE_PASSWORD_CREDENTIAL`, `TYPE_PUBLIC_KEY_CREDENTIAL`). The system binds to providers in
  a query phase (`onBeginGetCredentialRequest` / `onBeginCreateCredentialRequest`), shows one
  system sheet, then launches the chosen provider's activity to finish.
  Source: https://developer.android.com/identity/sign-in/credential-provider
- Android's own docs: "On Android 14 (API level 34) and higher, Credential Manager also works
  with any third-party credential provider selected by the user." Passkeys themselves are
  supported from Android 9 (API 28) — but only through Google's provider below API 34.
  Source: https://developer.android.com/identity/passkeys/architecture
- The system side lives in `frameworks/base/services/credentials/`
  (`CredentialManagerService`, provider sessions, selection UI) plus
  `frameworks/base/core/java/android/credentials/` and `android/service/credentials/`.
  The service starts only when the `android.software.credentials` system feature is declared.
  Sources: https://aospbooks.github.io/aosp-internal-book/41-credential-manager/ ,
  https://git.jules.my/repos/hibreak-credentialmanager
- Chrome on Android 14+ integrates Credential Manager, so third-party managers can provide
  passkeys in the browser. Source: https://developer.chrome.com/blog/passkeys-on-credential-manager?hl=en
- Example provider limit, documented by Bitwarden: "On Android, version 14.0 or higher is
  required for storing and using passkeys." And: "Android does not allow 3rd party passkey
  providers like Bitwarden to support passkey-based 2FA (a.k.a. non-discoverable credentials);
  Bitwarden-stored passkeys can only be used as a primary login credential." This is a limit
  of Android 14's switchboard, not of the providers — see section 2.7 for what our design can
  do about it.
  Source: https://bwmarketingsite.z13.web.core.windows.net/help/storing-passkeys/

### Android 13 (API 33): Play services only

- There is no `CredentialManagerService`, no `CredentialProviderService` API, no provider
  settings screen, no `android.software.credentials` feature. The whole switchboard is
  missing, not just a toggle.
- For native apps, the Jetpack `androidx.credentials` library still works on API 28–33, but
  only via the `credentials-play-services-auth` artifact — i.e. Google Password Manager inside
  Play services is the provider. Google's migration doc: Play Services Auth is "needed for
  credentials support from play services, for devices running Android 13 and lower."
  Source: https://developer.android.com/identity/sign-in/fido2-migration
- For the web, Chrome's Java layer (`org.chromium.components.webauthn.Fido2CredentialRequest`)
  routes pre-Android-14 requests to the Google Play Services FIDO2 APIs ("Uses the Google Play
  Services Fido2 APIs"), including enumeration of credentials and local non-discoverable
  credentials. On Android 14+ it can route to Credential Manager instead (`CredManHelper`).
  Sources: https://chromium.googlesource.com/chromium/src/+/main/components/webauthn/android ,
  https://developer.chrome.com/blog/passkeys-on-credential-manager?hl=en
  ("On earlier versions of Android, Google Password Manager is displayed on an interface
  provided by Google Play services.")
- Result on Android 13: a site calling `navigator.credentials.get()` in Chrome reaches Play
  services FIDO2 and Google Password Manager only. No installed password manager is ever
  consulted, no matter what is installed or enabled.

### Where provider keys actually live

A synced passkey in a password manager is an encrypted vault item: the private key sits inside
the manager's encrypted vault (e.g. Bitwarden/Vaultwarden `login.fido2Credentials[]` in the
cipher data), and the client performs the WebAuthn signature on-device after unlocking. The
server only stores the encrypted blob; passkey support depends on clients.
Sources: https://safeguard.sh/resources/blog/self-hosted-password-managers-explained-encryption-sync-backups-and-risks ,
https://github.com/xiaolai/claviger

Design consequence: the framework never needs the key. It only needs to deliver the request
(challenge, RP ID, origin, allowed credential IDs) to the chosen provider and carry the signed
assertion back. ES256 assertion signing over `authenticatorData || SHA-256(clientDataJSON)`
is standard WebAuthn and stays inside the provider. The hard part is purely request routing,
provider selection, and doing both safely — exactly what Android 14's switchboard does, and
what this framework re-creates for API 33.

## 2. Generalized design: a Credential Manager mirror for Android 13

Three parts, mirroring Android 14's model:

1. **Interception module** (Vector/LSPosed) — captures passkey get/create requests inside
   Chrome before they go to Play services, and hands them to the framework app.
2. **Framework app** (the switchboard) — provider registry, settings, picker sheet, request
   routing, result delivery back to the module. Holds no keys, ever.
3. **Provider apps** — any password manager implementing the provider protocol (section 2.3).
   Keys, vault unlock, biometric gate, and signing all live here.

### 2.1 Interception layer

- Primary hook point: inside Chrome's process, the Java WebAuthn layer
  (`org.chromium.components.webauthn.Fido2CredentialRequest` and/or `Fido2ApiCallHelper`;
  exact class/method signatures to confirm on-device in the spike — Chromium source shows
  these classes and the pre-14 FIDO routing, and Chrome's Java layer is open-source with
  stable-ish names, unlike obfuscated Play services).
- On a get-assertion or create-credential request, the module extracts: operation type,
  RP ID, origin, challenge / clientDataHash, allowCredentials / excludeCredentials,
  user-verification requirement, mediation type. It then asks the framework app (signature-
  permission-gated IPC) whether any enabled provider has a matching entry.
- If a provider matches (or the user has set "always ask"), the module holds Chrome's
  callback, the framework runs selection + provider finish (2.3/2.4), and the module delivers
  the signed assertion/attestation through the same callback Chrome expects from Play
  services. If nothing matches, the module does nothing and Chrome's normal Google flow runs
  untouched (section 2.6).
- Scope honesty: this covers Chrome and, unverified per fork, Chromium forks sharing the same
  Java layer. Native apps on API 33 call Jetpack Credential Manager → Play services FIDO2,
  not Chrome. Intercepting that path means hooking Play services internals (route 3b:
  obfuscated, silent updates, high detection risk). Native-app coverage is therefore a later,
  research-gated phase, not part of the MVP. The framework/protocol design does not change
  if that phase ever happens — only the interception point does.

### 2.2 Provider declaration and registry

Mirror Android 14's declaration shape so provider authors recognize it:

- A provider app declares a service with intent action
  `android13.credentials.CredentialProviderService` (final namespace TBD) plus a meta-data
  XML declaring capabilities: `TYPE_PUBLIC_KEY_CREDENTIAL` (and optionally
  `TYPE_PASSWORD_CREDENTIAL` for a later phase), supported algorithms (ES256 etc.), and
  whether it supports discoverable and/or non-discoverable credentials.
- The framework app discovers providers by querying that intent, and shows them in its
  settings screen: enable/disable per provider, choose a default provider, "always ask" vs
  "default provider first" behavior. This replaces Android 14's system settings screen, which
  does not exist on API 33.
- Registry integrity: the framework records each provider's package name + signing-certificate
  hash at enable time. If a provider's signature changes, it is disabled until the user
  re-enables it. Providers likewise verify the framework app's signature before answering —
  both directions authenticated, so a random app cannot impersonate the switchboard and farm
  signature requests, and a lookalike app cannot silently replace a provider.

### 2.3 Provider protocol (the contract any password manager implements)

Deliberately shaped like Android 14's `CredentialProviderService`, so an existing Android 14
provider can add an Android 13 shim by mapping callbacks instead of redesigning:

| Android 14 | This protocol |
|---|---|
| `onBeginGetCredentialRequest` | `beginGetCredential(request) → entries` |
| `onBeginCreateCredentialRequest` | `beginCreateCredential(request) → entries` |
| `GetCredentialEntry` / `CreateEntry` | entry: id, type, title, subtitle, icon, last-used |
| `PendingIntent` to provider activity | finish intent with full request bundle |
| `GetCredentialResponse` / `CreateCredentialResponse` | result bundle (assertion / attestation) |
| `GetCredentialException` types | error bundle with typed error code |

Transport: bound service (AIDL) for the query phase, activity + result intent for the finish
phase — the same split Android 14 uses, because the finish phase needs UI (unlock, biometric)
and the query phase must not show any.

**Query phase — `beginGetCredential`** (no UI, no unlock, must answer fast, metadata only):
- Framework → provider: RP ID, origin, allowed credential IDs (may be empty for discoverable
  flow), user-verification requirement, mediation type, calling app/browser identity.
- Provider → framework: zero or more entries. Each entry: opaque entry ID, credential type,
  display title/subtitle (e.g. account name), icon, last-used timestamp. **No key material,
  no signatures, nothing secret.** An empty list means "not mine" and is a normal answer.
- Timeout: framework waits a short bounded time per provider (Android 14 behaves similarly);
  a slow or crashed provider is skipped for this request, loudly logged, never blocking login.

**Selection**: framework picker sheet (2.4). User picks an entry, picks Google fallthrough,
or cancels.

**Finish phase — get**: framework launches the chosen provider's activity with the full
request: RP ID, origin, challenge, clientDataHash (and clientDataJSON where available),
selected entry ID, allowed credential IDs, UV requirement.
- Provider responsibility: verify origin/RP-ID binding itself (2.5), unlock vault, run
  biometric/PIN user verification if required, sign, increment signCount if it tracks it.
- Provider → framework result bundle: credential ID, authenticatorData, clientDataJSON,
  signature, userHandle (if any). Or a typed error: `user_cancelled`, `no_credential`,
  `provider_locked`, `origin_mismatch`, `uv_failed`, `internal_error`.
- Framework → module → Chrome callback, in the exact shape Chrome expects from Play services.

**Create phase** mirrors get: `beginCreateCredential` receives RP, user name/display name,
challenge, excludeCredentials, attestation preference, algorithms; entries represent
"create in this vault/account" choices; finish returns attestation object (format `none`,
provider's own AAGUID), credential ID, and public key. RPs may reject unknown authenticators —
that is inherent to any third-party provider, Android 14 included.

**User-verification responsibility**: the provider, always. The framework never sees
biometrics or PINs and never asserts UV. The provider sets the UV flag in authenticatorData
only when verification actually happened. The framework's picker is selection, not
verification — same split as Android 14.

**Android 14 shim story**: a manager that already implements `CredentialProviderService`
maps `onBeginGetCredentialRequest → beginGetCredential`, entry types 1:1, and reuses its
existing finish activity, adding one intent filter + the AIDL stub. That is the adoption
path: minimal work per provider, no fork of the manager required if upstream accepts the shim.

### 2.4 Picker and settings UX

- Picker sheet is owned by the framework app and styled like a system sheet: entries grouped
  by provider (provider name + icon), most-recently-used first, a clearly separated
  "Google Password Manager" fallthrough entry when Google might also have credentials, and
  cancel. It must appear fast and never trap the user: cancel returns a clean error to
  Chrome, and the site sees a normal WebAuthn cancellation.
- Settings (framework app): provider list with enable/disable, default provider, behavior
  toggle (always ask / prefer default), per-provider signature status, and a loud warning
  surface if the interception module is not active (e.g. Chrome updated and hooks missed) —
  fail loud, never silently pretend providers are available.
- Biometric/PIN gate placement: inside the provider's finish activity (2.3), using the
  system biometric prompt, showing RP ID/origin where the prompt allows. The framework adds
  no second gate; double-prompting would diverge from Android 14 behavior.

### 2.5 Trust boundary and origin/RP-ID enforcement

- **Keys never enter the framework or module.** Signing happens only inside the provider app,
  after its own unlock + UV. The framework is a router; compromising it yields metadata
  (which sites, which providers), not keys and not signatures — provided providers enforce
  the next point.
- **Origin/RP-ID binding is enforced twice.** WebAuthn phishing resistance comes from the
  browser checking page origin against RP ID before signing. The hook must sit at or after
  Chrome's own validation if possible (spike determines exactly where); regardless, the
  protocol passes the true origin and RP ID to the provider, and the provider **must**
  re-check the registrable-domain-suffix rule and refuse mismatches (`origin_mismatch`).
  Never sign for a mismatched origin, whoever asks.
- **Honest hook trust limit**: the origin/RP ID the framework forwards are only as
  trustworthy as the hook inside Chrome. A compromised Chrome process or a malicious module
  with the same hook position could lie about origin. This is the same trust position
  Android 14 gives the OS switchboard, except ours is a rooted-device framework, not the OS.
  Providers mitigate by showing RP ID/origin in their own UI before signing, so the user sees
  what they are approving. This limit is stated, not hidden.
- **IPC authentication both ways** (2.2): signature permissions + recorded cert hashes, so
  neither a fake switchboard nor a fake provider can join the flow silently.
- **Failure mode**: fail closed and loud. Any mismatch, timeout, or error → typed error to
  Chrome and/or Google fallthrough per user choice. No silent fallback signing, ever.

### 2.6 Coexistence with Google Password Manager

- Google's provider is not replaced or blocked. When third-party entries exist, the picker
  offers them plus a Google fallthrough entry; choosing Google (or cancelling into it, per
  settings) releases the request to Chrome's normal Play services flow byte-for-byte.
- When no third-party provider returns entries, the module does not intercept at all: Google
  flow runs exactly as today, including its own sheet. Existing Google-stored passkeys are
  never broken, hidden, or migrated.
- Conditional mediation (autofill-style passkey suggestions) on API 33 is served by Play
  services; whether the hook can join that flow without breaking it is a spike question.
  MVP targets modal `navigator.credentials.get/create` only, and must not degrade conditional
  mediation — if interception would disturb it, conditional requests pass through untouched.

### 2.7 Discoverable vs non-discoverable credentials

- Android 14's switchboard does not let third-party providers answer non-discoverable
  (2FA-style, allowCredentials-based) requests; providers document this limit (section 1).
- This design intercepts the raw request, including allowCredentials, and the protocol
  carries allowed credential IDs in both phases. So **non-discoverable support is possible
  here in principle**: the provider matches entries against the allowed IDs in the query
  phase and signs in the finish phase. Providers declare support in their capabilities XML
  (2.2); the framework only routes non-discoverable requests to providers that declare it.
- Discoverable (usernameless) flow is the primary case and must work first. Non-discoverable
  is a protocol-supported capability to verify in the spike/MVP against a test RP, not a
  promise — Chrome's pre-14 path handling of allowCredentials at the hook point is exactly
  what the spike logs.

## 3. Candidate interception routes

### a. Vector module hooking Chrome's WebAuthn layer + framework app — RECOMMENDED

As designed in section 2. Feasibility medium-high: open-source Chromium Java layer, stable-ish
class names, Vector already the team's hook platform. Risks: Chrome updates renaming
internals (maintenance tax, section 6), possible integrity/anti-tamper interaction
(unverified — measure in spike), hook position relative to origin validation (2.5).

### b. Vector module hooking Play services FIDO2 internals

One hook point would cover browsers and native apps. Feasibility low-medium: Play services is
closed-source and obfuscated, updates frequent and silent, highest Play Integrity /
DroidGuard trip risk. Only if route (a) proves impossible and native-app coverage is truly
needed. The protocol/framework design is unchanged either way.

### c. Magisk module backporting Android 14 Credential Manager

Transplant `CredentialManagerService` + framework APIs + UI APK + settings + SELinux policy
into Android 13 via magic mount. Feasibility very low: depends on API 34 internals across
framework jars, and Chrome on API 33 checks OS version and would still not call Credential
Manager — even a working transplant may never receive browser requests. The one known Magisk
module in this space only declares the feature flag on an Android 14 ROM. 6–12+ weeks,
bootloop risk. Do not.

### d. Autofill framework route (Android 8+)

An `AutofillService` fills usernames/passwords but has no WebAuthn assertion API: it cannot
receive a challenge and return a signature. Android docs position autofill as the pre-14
integration for passwords, with passkeys requiring provider APIs.
Source: https://developer.android.com/identity/sign-in/credential-provider
Dead end at the protocol level.

### e. caBLE / hybrid transport (cross-device QR)

Lets a phone act as authenticator for a *different* device (desktop QR + BLE proximity).
Does not help phone-as-client, and only serves passkeys the platform provider holds.
Sources: https://docs.barcoder.ai/docs/standards/fido-hybrid-qr ,
https://www.corbado.com/blog/webauthn-passkey-qr-code
Wrong direction.

### f. Existing projects

Section 0. Providers exist but require Android 14; root modules repair Android 14 routing.
Nothing implements a provider switchboard for Android 13.

### g. Browser-extension/userscript interception in one browser

Override `navigator.credentials` in page context (what manager extensions do on desktop;
see Appendix A). Works per-browser only, injection must be proof against the site itself,
and it is not a system-wide provider framework. Useful as a reference implementation, not
the design.

## 4. Classification answer

**Vector (LSPosed) interception module + framework (switchboard) app + provider protocol.**
The missing piece is an Android system service, which no app owns — no target for a
Morphe-style patch, and a plain app has no registration API on API 33. A Magisk backport
transplants the service and still would not be called by Chrome on Android 13. The hook
intercepts at the last open-source Java layer before Play services; the framework app
re-creates the registry/picker/routing Android 14 does in the OS; providers are ordinary apps
implementing a documented contract. Name it like what it is: a credential-provider framework
for Android 13 — a Credential Manager mirror.

## 5. Security analysis (generalized trust model)

- **Key custody**: keys live only in provider apps, under each provider's own vault security
  (encrypted at rest, unlock-gated). The framework/module store no keys, no signatures, no
  vault data — only provider registry metadata and transient request data. A framework breach
  leaks metadata, not credentials.
- **Who can sign**: only a user-enabled provider, only after its own unlock + UV, only for an
  RP ID matching a stored credential, only with the exact challenge/clientDataHash delivered.
  The framework cannot sign and cannot make a provider sign without the provider's UI/UV.
- **Signature-oracle abuse**: a malicious app impersonating the framework to farm assertions
  → blocked by provider-side signature verification of the caller (2.2) plus provider UI
  showing RP ID/origin before signing. A malicious provider harvesting requests → it only
  receives requests the user routes to it, and query-phase data is metadata the picker would
  show anyway; enablement is explicit and signature-pinned.
- **Origin/RP-ID**: double enforcement (Chrome, then provider), fail closed on mismatch, and
  the honest hook-trust limit stated in 2.5. UV flag set only on real verification.
- **signCount / attestation**: providers maintain signCount per their own policy (many
  synced-passkey RPs accept 0). Create flow uses attestation `none` with the provider's
  AAGUID; RP rejection of unknown authenticators is inherent, same as Android 14.
- **Picker spoofing / overlay**: picker is framework-owned; providers must not draw their own
  selection UI. System biometric prompt only. Rooted-device overlay risk exists platform-wide
  and is not worsened by this design beyond adding one more prompt surface — stated plainly.
- **Play Integrity**: hooking Chrome modifies no APKs, but root + Vector already affect
  integrity verdicts; whether Chrome/GMS additionally detect this hook is unverified —
  measure in spike (verdict before/after module enabled). Route 3b (GMS hooking) carries
  materially higher detection risk.
- **Failure mode**: fail closed and loud, typed errors, Google fallthrough preserved. If the
  module is inactive (Chrome update), settings surface says so loudly instead of providers
  silently never being asked.

## 6. Phasing and effort (generalized build only)

Phase 0 — Spike / probes (1–2 days). Logging only, cheapest discriminating experiments:
1. Confirm on-device: Android/API level, Chrome version, Vector scope can include Chrome.
2. Logging-only module on Chrome's WebAuthn Java entry points (exact signatures from the
   installed Chrome APK's dex, not from memory). Log: operation, RP ID, origin,
   allowCredentials present?, discoverable vs non-discoverable, conditional vs modal, and
   where origin validation happens relative to the hook point.
3. Protocol proof: dummy provider app implementing begin/finish with a throwaway key,
   assertion verified against a local WebAuthn test RP.
4. Play Integrity verdict before/after enabling the logging module.
Kill criteria: hook points unreachable/unstable in installed Chrome; request data (challenge,
RP ID, credential ID, origin) not visible at any Java hook point; delivering a result through
Chrome's callback proves impossible without breaking the Google path.

Phase 1 — Framework MVP (3–5 weeks):
1. Interception module: get + create, modal flow, Google fallthrough, loud inactive state.
2. Framework app: provider registry/discovery, settings (enable/default/behavior), picker
   sheet, query/finish routing, timeouts, typed errors.
3. Provider protocol v1: AIDL + intent contracts, capabilities XML, sample/shim library so a
   password manager can implement it with minimal code.
4. One reference provider implementation (local encrypted key store, biometric gate) proving
   the API end-to-end against test RPs — a proof of the contract, not a hardcoded manager.
5. Tests: wrong-origin refusal, cancel paths, no-provider fallthrough byte-identical to
   today, provider crash/timeout, signature-change disablement.
Kill criteria: assertion delivery rejected by Chrome for reasons we cannot fix honestly;
Chrome update during the phase breaks hooks twice (maintenance signal); picker latency makes
login unusable.

Phase 2 — Hardening / general release (3–6 more weeks):
1. Non-discoverable flow verified against test RPs; conditional-mediation investigation.
2. Chromium-fork coverage check; hook resilience (multiple candidate signatures, loud
   failure when none match); update-verification routine per Chrome major.
3. Provider adoption kit: shim sample for an existing Android 14 provider, docs, test RP.
4. Native-app (Play services) interception research gate — only with eyes open on route 3b
   risk; framework/protocol unchanged if pursued.
Ongoing maintenance budget: re-verify on every Chrome major update. If that budget is not
acceptable, stop after Phase 1 and treat it as a personal framework, not a release.

Explicitly not planned: Magisk backport (3c), autofill (3d), caBLE (3e), any single-site or
single-manager special case anywhere in module, framework, or protocol.

## Appendix A. Ready workarounds that exist today (not part of the design)

1. **Password-manager browser extension inside Firefox or Edge on Android** (e.g. Bitwarden's
   extension): overrides `navigator.credentials` and answers passkey requests from the vault,
   same mechanism as laptop. Exists but **not officially supported** by Bitwarden; some
   functionality known broken. One Vaultwarden forum user reports passkeys working in Firefox
   on Android where Opera failed. A 10-minute test; if it works, that browser is covered with
   zero building — but it is one browser, one manager, not a provider framework.
   Sources: https://community.bitwarden.com/t/feedback-about-bitwarden-on-android-browser-extensions-and-passkeys/97966/2 ,
   https://vaultwarden.discourse.group/t/vaultwarden-and-passkey/4937
2. **Authenticator-code (TOTP) login option** on a given site: solves that one site's phone
   login cheaply; irrelevant to generalized provider capability.
3. **Second passkey in Google Password Manager**: Google's provider works on Android 13
   natively; the key then lives in Google instead of the user's manager. Standard flow,
   unverified end-to-end here.

## Sources

- https://developer.android.com/identity/sign-in/credential-provider
- https://developer.android.com/identity/passkeys/architecture
- https://developer.android.com/identity/sign-in/fido2-migration
- https://developer.chrome.com/blog/passkeys-on-credential-manager?hl=en
- https://bwmarketingsite.z13.web.core.windows.net/help/storing-passkeys/
- https://keyguard.dev/docs/passkey-provider/
- https://github.com/mimi89999/Authnkey
- https://modules.lsposed.org/module/io.github.howard20181.hyperpasskey/
- https://git.jules.my/repos/hibreak-credentialmanager
- https://www.wares.gg/apps/open-passkey-authenticator
- https://github.com/paulo-raca/android-fido-authenticator
- https://github.com/xiaolai/claviger
- https://chromium.googlesource.com/chromium/src/+/main/components/webauthn/android
- https://aospbooks.github.io/aosp-internal-book/41-credential-manager/
- https://docs.barcoder.ai/docs/standards/fido-hybrid-qr
- https://www.corbado.com/blog/webauthn-passkey-qr-code
- https://safeguard.sh/resources/blog/self-hosted-password-managers-explained-encryption-sync-backups-and-risks
- https://community.bitwarden.com/t/feedback-about-bitwarden-on-android-browser-extensions-and-passkeys/97966/2
- https://vaultwarden.discourse.group/t/vaultwarden-and-passkey/4937

Unverified items are marked "unverified" inline: exact Chrome hook signatures on the installed
build, Play Integrity interaction, Chromium-fork coverage, conditional-mediation behavior at
the hook point, and the absence of any existing Android 13 provider framework.


## Deep-research verification (2026-12-20)

Second, adversarial sweep ordered by the user ("আসলে কোনো existing project নাই তো —
deep research করো"): assume someone built it, try to refute the claim *"nobody has
built a way for a third-party password manager to act as a passkey credential
provider on Android 13 (API 33) or below"*. Exact case: rooted Android 13 phone,
passkeys in a third-party manager (Bitwarden/Vaultwarden), usable in Chrome/apps
on the phone, no Google Password Manager.

### Verdict: confirmed for the exact case — partials exist, none is the provider

No project, module, ROM feature, or forum report was found of a third-party
password manager acting as a system passkey provider on Android 13 or below,
rooted or not. Every root/module/settings trick found repairs Android 14
Credential Manager routing; none backports it. Maintainers say so explicitly:
Authnkey's mimi89999 (2026-08-09, reply to "support Android 13"): *"This isn't
possible. The app relies on Credential Manager, which was introduced in Android
14."* (https://github.com/mimi89999/Authnkey/issues/90) Bitwarden's micahblut
(2024-05-16, reporter on Android 13): *"Android 14 or above is required to use a
3rd party passkey provider like Bitwarden."*
(https://github.com/bitwarden/mobile/issues/3237) 1Password staff (2025-07-01):
*"Android 13 has a limitation that it doesn't support passkeys in third-party
password managers… out of our hands."*

### Closest partials (labelled exactly; none solves the exact case)

1. **PassKeyChain** (rsnel, Show HN 2026-11-08, https://rsnel.github.io/passkeychain/)
   — imports/syncs Bitwarden/Vaultwarden passkeys, runs Android 9+, signs in **on a
   computer** by scanning its FIDO hybrid QR (create via QR too). On-phone provider
   role is explicitly Android 14+. Partial: Bitwarden passkeys usable *from* an
   Android 13 phone, only for another device; no Chrome/app use on the phone itself.
2. **Bitwarden extension inside Firefox Android** — officially unsupported on mobile
   browsers. Success reports: n=2, both weak (Ryder17z, Bitwarden Community
   2026-05-05, "extension works fine" on phone, fails on tablet; DiscoC, Vaultwarden
   forum, Aug–Nov 2026, Firefox "works on every instance", passkeys save to
   Bitwarden, login sometimes offered). Neither states Android/Firefox/extension
   versions or create-vs-get cleanly. Detailed failure reports: n=2
   (bitwarden/clients#20165, Android 16, create fails; Quetta/Galaxy S24, create +
   authentication fail with extension enabled). Edge Android: zero passkey reports
   either way. Label: unverified on Android 13, one-browser-only even if it works.
3. **microG GmsCore FIDO** (https://github.com/microg/GmsCore) — replaces Play
   Services: own screen-lock passkey store + USB/NFC keys + hybrid/caBLE
   (v0.3.14.250932, 2026-04-10) reachable on Android 13 via the GMS FIDO2 API.
   Credential Manager provider role is Android 14+ only (`@RequiresApi(34)` in
   code). Third parties cannot plug in; Bitwarden keys never offered (#3698 open).
   Partial: passkeys without Google on 13, but keys live in microG, not the manager.
4. **webauthn-for-webview-shells** (cmyfqwq, LSPosed, Android 7+, WebView 124+) —
   flips the official androidx.webkit WebAuthn switch in Via/Quark shells. Who
   answers on Android 13: GMS FIDO2 = Google Password Manager (or microG), never
   Bitwarden. Partial: passkeys in a shell browser on 13, Google/OEM vault only.
5. **WearAuthn** (fmeum) — Wear OS watch as FIDO2 key over NFC signs in phone
   Chrome; keys live on the watch, not in the manager. Out of scope partial.
6. **Edge Android + Bitwarden extension** — desktop-style interception inside Edge
   only; no source proves passkey sign-in works on Edge Android 13. Unproven.

### False-positive traps checked and cleared

- **Open Passkey Authenticator** store copy says "Android 13 or higher"; its README
  says below Android 14 is not supported, APK floor is 14. Stale store copy.
- **Passchain, Authnkey, KeePassDX (4.2.0+), Password Store passkey edition,
  aman-dhakar-191/passkey-provider-android, Fenko Vault app, LibreCaBLE, fidont,
  YubiKey Passkey Enabler, Samsung Pass (One UI 6 = Android 14)** — all provider
  role Android 14+ only, verified per project.
- **HyperPasskey, Passkey Google Fix, FuckMiuiPasswords, hypernative,
  gms-passkey-allowlist-fix, OPlusCameraFido, Android Credential Switcher,
  CredSwitcher, hibreak-credentialmanager** — Android 14+ routing repair /
  provider-list manipulation; `credential_service` settings do not exist pre-14.
- **ROMs:** LineageOS 20 (Android 13) changelog has no credential-provider feature;
  GrapheneOS 13-era passkeys = sandboxed Play Services, Play-free only via Android
  15 Credential Manager; CalyxOS 4.x microG FIDO2 partial, no provider feature.
  No `CredentialManagerService` backport found in any form.
- **Adjacent authenticators** (paulo-raca/android-fido-authenticator dead 2022,
  Trojan295/android-webauthn-token dead 2019, tejado/Authorizer, google/OpenSK,
  ukey, cable-uhid-bridge) — other-device keys, own vaults, none loops back into
  the same phone's Chrome with manager-stored keys.

### Search coverage (evidence of absence)

- **GitHub repo search:** ~40 phrasings (`credential manager android 13`,
  `passkey lsposed`, `webauthn xposed`, `fido2 lsposed`, `passkey magisk`,
  `credentialmanager backport`, `navigator.credentials hook`,
  `Fido2CredentialRequest`, topic searches, Chinese phrasing) — empty or only the
  candidates above.
- **GitHub code search:** `Fido2CredentialRequest` (Chromium forks only),
  `CredentialProviderService backport` (0 hits), `IXposedHookLoadPackage passkey/
  webauthn/fido` (0/0/0), `Fido2ApiClient hook` (0), `com.google.android.gms.fido`
  (no hook module).
- **Module repos:** Xposed-Modules-Repo org (1,957 repos, feeds
  modules.lsposed.org) — `passkey` returns HyperPasskey + 2 routing modules only,
  `credential`/`fido`/`webauthn` none. Magisk-Modules-Alt-Repo (143 repos) — none.
- **Issues/trackers:** bitwarden/mobile+android+clients, AChep/keyguard-app,
  mimi89999/Authnkey, Kunzisoft/KeePassDX, microg/GmsCore — maintainer quotes
  above, no workaround or fork linked anywhere.
- **Forums/community:** 46 web queries across XDA, Reddit (r/androidroot,
  r/Bitwarden, r/Vaultwarden, r/passkeys, r/LSPosed — poorly indexed, weaker
  absence), Hacker News, Bitwarden/Vaultwarden/1Password forums. Only hits:
  partials above, failure reports on Android 13 (HN Jelly Star comment; XDA user
  flashing Android 14 *because* "passkeys API wasn't available in android 13"),
  and a Nov 2026 Bitwarden feature request proposing PassKeyChain-style hybrid
  precisely because Android ≤13 users are "completely locked out".
- **ROM/backport/adjacent:** ~23 web queries + ~20 gh repo/code/issue searches
  (LineageOS/GrapheneOS/CalyxOS, microG code + releases, caBLE/OpenSK/virtual
  authenticators, Chromium forks, Kiwi/Edge/Firefox extension routes).

Caveats: GitHub code search does not index all forks/private repos; Reddit
absence is weaker (indexing); microG-on-13 and extension-in-Firefox were not
device-verified here. Within those limits: the gap is real, and building sigil
is not reinventing an existing wheel. The one ready-to-try partial remains the
Bitwarden extension in Firefox Android (10-minute test, unverified), and
PassKeyChain covers computer sign-in from the phone today.
