# Bitwarden/Vaultwarden reference provider — research + design

Date: 2026-12-21. First real provider for the generalized sigil protocol.
Framework/protocol stay manager-agnostic; everything Bitwarden-shaped lives in
`provider-bitwarden/` only. Clean-room implementation from protocol facts:
Bitwarden clients are GPL-3.0 (copying code would make sigil GPL), Keyguard is
source-available personal-use only (no reuse). Reference only, no copied code.

## Goal / scope batch 1

- Provider app `io.github.fahadbinhussain.sigil.bitwarden`, separate APK, own OTA entry.
- Settings: server URL + email (plain prefs). Master password only in provider
  unlock UI, never stored, never logged. Tokens encrypted with Android
  Keystore AES-GCM key. Private keys never leave provider process.
- Query phase metadata-only from local encrypted cache (rpId, userName,
  credentialId); finish phase = unlock (master password or cached session
  within TTL) + device-credential UV + sign inside provider.
- Create: ES256, attestation none, counter "0", discoverable, store cipher
  via API. Get: decrypt keyValue in provider, sign authData||clientDataHash,
  counter 0 stays 0 (matches Bitwarden/Keyguard: synced copies cannot keep one
  counter in step); counter >0 increments and PUTs back, failure logged loud.
- 2FA: TOTP (0) + email (1) + remember (5); other providers fail loudly by name.
- Test account only. Never a real vault in code/tests/logs.

## Auth (researched, cited)

- Prelogin: `POST {identity}/accounts/prelogin/password` body `{"email":...}`;
  on 404 (Vaultwarden <1.36) `POST {identity}/accounts/prelogin`. Response
  `kdfSettings{kdfType,iterations,memory,parallelism}` preferred, legacy
  `kdf/kdfIterations/kdfMemory/kdfParallelism` accepted, either casing.
  kdfType 0=PBKDF2-SHA256, 1=Argon2id. Salt = trimmed lowercased email unless
  non-null salt returned.
  Sources: https://contributing.bitwarden.com/architecture/deep-dives/authentication/
  https://sdk-api-docs.bitwarden.com/src/bitwarden_auth/login/login_via_password/password_prelogin_response.rs.html
- Token: `POST {identity}/connect/token` form: grant_type=password,
  username=email, password=masterPasswordHash (never master password),
  scope=api offline_access, client_id, deviceType, deviceIdentifier (stable
  UUID per install), deviceName, twoFactor* on retry. Success carries
  access_token, refresh_token, Key (encrypted user key), PrivateKey, Kdf*.
  Sigil sends client_id=mobile, deviceType=0 (Android), deviceName
  "sigil bitwarden provider" — honest labelling; server version-gating of
  third-party clients is UNVERIFIED, test instance decides, failure is loud.
  Sources: https://contributing.bitwarden.com/architecture/deep-dives/authentication/
  https://docs.cozy.io/en/cozy-stack/bitwarden/
- 2FA required: HTTP 400 error=invalid_grant, "Two factor required.",
  TwoFactorProviders[] + TwoFactorProviders2{}. Retry same grant +
  twoFactorToken/twoFactorProvider/twoFactorRemember. Providers:
  0 Authenticator, 1 Email, 2 Duo, 3 Yubikey, 4 U2f, 5 Remember,
  6 OrganizationDuo, 7 WebAuthn.
  Source: https://contributing.bitwarden.com/architecture/deep-dives/authentication/two-factor-auth/
- Refresh: grant_type=refresh_token, same client_id. Refresh token treated as
  long-lived secret at rest (Keystore-encrypted).
- Sync: `GET {api}/sync` Bearer. profile.key = encrypted user key,
  ciphers[] etc. Source:
  https://sdk-api-docs.bitwarden.com/src/bitwarden_api_api/models/sync_response_model.rs.html
- Cipher create `POST {api}/ciphers`, update `PUT {api}/ciphers/{id}` with
  lastKnownRevisionDate. Payload fields all EncStrings; encryptedFor=user UUID.
  Source: https://sdk-api-docs.bitwarden.com/src/bitwarden_api_api/models/cipher_request_model.rs.html
- Server URL shape: user enters base URL; identity = {base}/identity,
  api = {base}/api (Vaultwarden + self-hosted Bitwarden shape). Bitwarden
  cloud split hosts (identity.bitwarden.com / api.bitwarden.com) handled by
  explicit known-host mapping in provider only, labelled in settings UI.

## Crypto (researched, cited)

```text
salt = trim(email).toLowerCase()
PBKDF2:   masterKey = PBKDF2-HMAC-SHA256(password, utf8(salt), iterations, 32)
Argon2id: masterKey = Argon2id v0x13(password, SHA256(utf8(salt)),
                                iterations, memory MiB->KiB, parallelism, 32)
masterPasswordHash = base64(PBKDF2-HMAC-SHA256(masterKey, utf8(password), 1, 32))
stretched: enc = HKDF-Expand-SHA256(PRK=masterKey, info="enc", 32)
           mac = HKDF-Expand-SHA256(PRK=masterKey, info="mac", 32)
userKey (64B) = EncString-decrypt(profile.key, stretched)  # enc||mac
```

- KDF param bounds enforced before deriving (malicious-server DoS): PBKDF2
  iterations 5000..2000000, Argon2id memory 16..1024 MiB, iterations 2..10,
  parallelism 1..16; outside = loud refusal.
  Source: https://sdk-api-docs.bitwarden.com/src/bitwarden_crypto/keys/kdf.rs.html
  https://bitwarden.com/help/kdf-algorithms/
- EncString wire `{type}.{iv_b64}|{data_b64}|{mac_b64}`. Type 2
  AesCbc256_HmacSha256_B64 is the workhorse; type 0 legacy no-MAC decrypt-only
  with loud warning, never encrypt; types 1,3-7 rejected loudly in v1
  (RSA org keys / COSE = later phase, named error, no silent skip).
  Type-2 decrypt: HMAC-SHA256(macKey, iv||data) constant-time verify BEFORE
  AES-256-CBC decrypt + PKCS7 strip.
  Source: https://sdk-api-docs.bitwarden.com/src/bitwarden_crypto/enc_string/symmetric.rs.html
- Per-cipher key: cipher.key = random 64B wrapped with user key (type 2),
  fields encrypted with cipher key. Create always keyed; read supports
  keyed + legacy unkeyed. Source: https://bitwarden.com/help/bitwarden-security-white-paper/

## Fido2Credentials (researched, cited)

`cipher.login.fido2Credentials[]`, every field EncString except creationDate.
Decrypted: credentialId ("b64."+base64url-no-pad, or UUID GUID from
Bitwarden-created), keyType="public-key", keyAlgorithm="ECDSA",
keyCurve="P-256", keyValue=base64url-no-pad PKCS#8 DER EC private key
(UNVERIFIED primary — verify via test instance export/interop),
rpId, rpName, userHandle (base64url-no-pad), userName, userDisplayName,
counter (string), discoverable ("true"/"false" string), creationDate.
One passkey per login item on create; read [0], warn loud if more.
Sources: https://sdk-api-docs.bitwarden.com/src/bitwarden_api_api/models/cipher_fido2_credential_model.rs.html
https://keyguard.dev/docs/passkeys/

Create ES256 only, none attestation, counter "0", discoverable, sigil own
AAGUID (never Bitwarden's), BE/BS flags documented in code. UV: honour RP
preference, device credential gate in provider, authData UP always, UV only
when actually verified. Cipher reprompt=1 forces master-password re-entry.

## Module structure

```text
provider-bitwarden/
  BwCrypto.java        pure Java: KDF, HKDF, EncString, key unwrap (unit tested)
  BwApi.java           HTTPS client: prelogin, token, refresh, sync, cipher CRUD
  BwVault.java         sync cache (encrypted at rest), cipher/Fido2 mapping
  ProviderSettings.java server/email prefs, Keystore-encrypted tokens
  BitwardenProviderService.java  query phase, metadata only
  FinishActivity.java  unlock + UV + create/sign, keys stay in process
  MainActivity.java    settings, login, sync status, OTA check
```

JSON: org.json (Android built-in; test jar in manual build).
Argon2id: BouncyCastle (pure Java, dexed; gradle dependency declared).
HTTP: HttpURLConnection, TLS default verification, cleartext refused except
explicitly-labelled localhost test server toggle (loud warning in UI).

## Test plan

1. Unit: KDF/HKDF/EncString vectors, cipher mapping, credentialId both forms,
   signing verify with public key.
2. Mock server fixture (local) for API shapes; then throwaway Vaultwarden
   >=1.36 self-hosted test account for interop (official client creates ->
   sigil asserts; sigil creates -> official client asserts). No docker in VM
   today: test instance hosting is a named blocker until arranged
   (free/self-hosted, closest to Dhaka if hosted).
3. Phone: OTA publish, install via laptop tap automation, webauthn.io
   register+authenticate with test account, Google fallthrough+cancel,
   logcat evidence, no duplicates.

## Unverified (verify during implementation)

keyValue PKCS#8 format primary source; client_id/version gating; email-2FA
send endpoint; type-7 COSE prevalence; cipher type=1 + conflict error shape;
counter>0 write-back obligation; Vaultwarden refresh rotation + localhost
HTTP. Each gets a loud error path, never a silent assumption.
