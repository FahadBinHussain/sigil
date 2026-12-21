# Chrome 151.0.7922.108 WebAuthn decompile map

Source: `split_chrome.apk` -> `classes.dex` (8,193 KB), marker
`chromium-TrichromeChromeGoogle6432.aab-stable-792210833`.

R8 puts obfuscated classes in the default package (`jadx` displays them under
`defpackage.*`, so `Class.forName(...)` takes the bare short name without a
package prefix).

## Isolated split ClassLoader

`mz9` / `wy9` are in `split_chrome.apk`, **not** in `base.apk`, so they are not
visible in `lpparam.classLoader` during `handleLoadPackage`. Chrome creates the
isolated split context inside
`org.chromium.chrome.browser.base.SplitChromeApplication#c("chrome")`.
`SigilModule` hooks that method and installs the WebAuthn hooks against
`((Context) param.getResult()).getClassLoader()`.

## Classes

| Chromium class | Obfuscated name | Role |
|---|---|---|
| `org.chromium.components.webauthn.InternalAuthenticator` | unchanged | entry point (holds `jm1 b`) |
| `org.chromium.components.webauthn.AuthenticatorImpl` | `jm1` | `F(i4b, wl1)` = `getCredential`, `x(z5l, yl1)` = `makeCredential`, `d(z5l)` = `continueMakeCredential`, `cancel()` |
| `org.chromium.components.webauthn.Fido2CredentialRequest` | `mz9` | `k(i4b, String, byte[], byte[], int)` = `maybeDispatchGetAssertionRequest`, `m(PendingIntent, int)` = `onGotPendingIntent` |
| `org.chromium.components.webauthn.Fido2ApiCallHelper` | `wy9` | `b(jm1, z5l, Uri, byte[], Bundle, ResultReceiver, s8i, y7i)` = `invokeFido2MakeCredential` |
| `org.chromium.components.webauthn.Fido2Api` | `ly9` | `b(...)` = `appendBrowserGetAssertionOptionsToParcel`, `d(...)` = `appendGetAssertionOptionsToParcel`, `e(...)` = `appendMakeCredentialOptionsToParcel` |
| `blink.mojom.GetCredentialRequestOptions` | `i4b` | `int b` mediation (0=required, 1=conditional, 2=immediate), `d6l c` publicKey |
| `blink.mojom.PublicKeyCredentialRequestOptions` | `d6l` | `byte[] b` challenge, `String d` rpId, `a6l[] e` allowCredentials, `int g` userVerification |
| `blink.mojom.PublicKeyCredentialCreationOptions` | `z5l` | `e6l b` rp, `f6l c` user, `byte[] d` challenge, `b6l[] e` pubKeyCredParams, `a6l[] g` excludeCredentials, `xm1 h` authenticatorSelection, `boolean y` isConditional |
| `blink.mojom.PublicKeyCredentialRpEntity` | `e6l` | `String b` id, `String c` name |
| `blink.mojom.PublicKeyCredentialUserEntity` | `f6l` | `byte[] b` id, `String c` name, `String d` displayName |
| `blink.mojom.PublicKeyCredentialDescriptor` | `a6l` | `byte[] c` id |
| `blink.mojom.PublicKeyCredentialParameters` | `b6l` | `int c` algorithmIdentifier |
| `blink.mojom.AuthenticatorSelectionCriteria` | `xm1` | `int d` userVerification |

## Hook points used by `SigilModule`

1. `mz9#k(i4b, String, byte[], byte[], int)` — captures `get` request + `String` origin.
2. `wy9#b(jm1, z5l, Uri, byte[], Bundle, ResultReceiver, s8i, y7i)` — captures `create` request + `Uri` origin.
3. `mz9#m(PendingIntent, int)` — swaps `arg[0]` (`PendingIntent`) for `PickerActivity` and keeps the original for Google fallthrough.

Note: R8 names are build-specific. Re-verify when Chrome updates past `792210833`.
