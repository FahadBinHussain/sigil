# spike test — on-device steps

Goal: prove (1) Chrome's Android 13 WebAuthn request is captured by the sigil
Vector module with request data visible, and (2) the dummy provider's answer
is accepted by a test page. Either fails loudly in the log = kill signal.

## install

1. Install both APKs: `sigil-framework-0.1.0-spike.apk` and
   `sigil-dummy-provider-0.1.0-spike.apk` (debug-signed spike builds).
2. Open Vector → Modules → enable **sigil**. Scope: tick **Chrome**
   (com.android.chrome). The module suggests this scope itself.
3. Force-stop Chrome, then open it once. Open the **sigil** app: the log
   should show `module loaded in com.android.chrome` and one
   `hook installed:` line per hook point found, plus `method absent:` lines
   for any that release Chrome renamed/inlined. Screenshot this log either
   way — it is the first spike evidence.
4. Open **sigil dummy provider** once; it should say no credentials stored.

## register (create)

5. In Chrome go to https://webauthn.io — enter any throwaway username,
   tap **Register**.
6. Expected: the **sigil picker** appears instead of Google Password
   Manager, showing "create in dummy vault". Tap it.
7. Dummy provider finish screen shows site + origin. Confirm (device
   credential prompt if a lock screen is set).
8. Expected: webauthn.io reports registration success. The dummy provider
   app now lists one credential for webauthn.io.
9. Failure shapes to screenshot: Google sheet appears instead (hook or swap
   missed), picker shows no entries (provider query failed), page error
   after confirm (response encoding rejected). The sigil app log names
   which stage failed.

## login (get)

10. On webauthn.io, same username, tap **Authenticate**.
11. Expected: sigil picker shows the dummy credential entry plus a
    "Google Password Manager" fallthrough entry. Tap the dummy entry,
    confirm, page reports authentication success.
12. Repeat once and tap **Google Password Manager** instead: Google's own
    sheet must appear and work exactly as before sigil (fallthrough proof).
13. Repeat once and tap **cancel**: page should show a clean cancellation.

## send back

- Screenshot of the sigil app log after Chrome start (hook install lines).
- Screenshot of picker + page result for register and login.
- If anything failed: screenshot of the failure + the sigil log. Logcat
  tag is `Sigil` (module + framework) and `SigilDummy` (provider) if a
  logcat capture is easier.

Kill criteria: no hook point reachable in installed Chrome, request data
(challenge / RP ID / origin / credential ids) not visible in the capture
log line, or the swapped PendingIntent breaking the Google fallthrough.
