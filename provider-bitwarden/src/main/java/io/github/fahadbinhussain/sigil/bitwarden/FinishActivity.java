package io.github.fahadbinhussain.sigil.bitwarden;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.util.Log;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import io.github.fahadbinhussain.sigil.protocol.SigilProtocol;
import io.github.fahadbinhussain.sigil.protocol.WebAuthn;
import java.security.Signature;
import java.util.Arrays;
import java.util.List;

/**
 * Finish phase: unlock (master password, 2FA when the server asks) +
 * device-credential user verification + create/sign inside this app.
 * Private keys never leave the provider process.
 */
public class FinishActivity extends Activity {
    private static final String TAG = "SigilBitwarden";
    private static final int REQ_DEVICE_CREDENTIAL = 7;
    private static final byte[] AAGUID = {
            0x73, 0x69, 0x67, 0x69, 0x6c, 0x2d, 0x62, 0x77,
            0x2d, 0x70, 0x72, 0x6f, 0x76, 0x69, 0x64, 0x65};

    private Bundle request;
    private boolean create;
    private TextView status;
    private EditText passwordField;
    private EditText twoFactorField;
    private List<Integer> twoFactorProviders;
    private int verifyAttempts;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        create = SigilProtocol.ACTION_FINISH_CREATE.equals(getIntent().getAction());
        request = getIntent().getExtras();
        String rpId = request.getString(SigilProtocol.KEY_RP_ID);
        String origin = request.getString(SigilProtocol.KEY_ORIGIN);
        Log.i(TAG, "finish open create=" + create + " rpId=" + rpId + " origin=" + origin);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);
        TextView title = new TextView(this);
        title.setText(create ? "create passkey in bitwarden vault"
                : "sign in with bitwarden passkey");
        title.setTextSize(20);
        root.addView(title);
        TextView detail = new TextView(this);
        String surface = request.getString(SigilProtocol.KEY_SURFACE);
        String dalStatus = request.getString(SigilProtocol.KEY_DAL_STATUS);
        detail.setText("site: " + rpId + "\norigin: " + origin
                + (SigilProtocol.SURFACE_NATIVE.equals(surface)
                        ? "\nsurface: native, dalStatus: " + dalStatus
                                + (SigilProtocol.DAL_TEST_BYPASS.equals(dalStatus)
                                        ? " (TEST RP BYPASS — assetlinks not verified)" : "")
                        : "")
                + "\nuser verification requested: "
                + request.getString(SigilProtocol.KEY_USER_VERIFICATION));
        root.addView(detail);
        status = new TextView(this);
        root.addView(status);

        if (!WebAuthn.originAllowed(origin, rpId, surface, dalStatus,
                request.getString(SigilProtocol.KEY_CALLING_CERT_SHA256))) {
            status.setText("ORIGIN MISMATCH — refusing. origin=" + origin
                    + " rpId=" + rpId + " surface=" + surface
                    + " dalStatus=" + dalStatus);
            Log.e(TAG, "origin mismatch refused origin=" + origin + " rpId=" + rpId
                    + " surface=" + surface + " dalStatus=" + dalStatus);
            Button close = new Button(this);
            close.setText("close");
            close.setOnClickListener(v -> fail(SigilProtocol.ERR_ORIGIN_MISMATCH,
                    "origin " + origin + " not allowed for rpId " + rpId
                            + " surface=" + surface + " dalStatus=" + dalStatus));
            root.addView(close);
            setContentView(root);
            return;
        }

        if (SigilProtocol.SURFACE_NATIVE.equals(surface)) {
            // origin passed the native check and goes into clientDataJSON verbatim
            Log.i(TAG, "native origin accepted dalStatus=" + dalStatus
                    + " origin=" + origin);
            if (SigilProtocol.DAL_TEST_BYPASS.equals(dalStatus)) {
                Log.w(TAG, "TEST RP BYPASS: signing under test-bypass dalStatus"
                        + " for rpId=" + rpId);
            }
        }
        if (!VaultSession.get().isUnlocked()) {
            passwordField = new EditText(this);
            passwordField.setHint("master password");
            passwordField.setInputType(
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
            root.addView(passwordField);
            twoFactorField = new EditText(this);
            twoFactorField.setHint("two-factor code (only if asked)");
            twoFactorField.setVisibility(android.view.View.GONE);
            root.addView(twoFactorField);
        }

        Button confirm = new Button(this);
        confirm.setText(create ? "unlock and create passkey" : "unlock and sign");
        confirm.setOnClickListener(v -> unlockThenVerify());
        root.addView(confirm);
        Button cancel = new Button(this);
        cancel.setText("cancel");
        cancel.setOnClickListener(v -> {
            setResult(RESULT_CANCELED);
            finish();
        });
        root.addView(cancel);
        setContentView(root);
    }

    private void unlockThenVerify() {
        if (VaultSession.get().isUnlocked()) {
            verifyThenSign();
            return;
        }
        ProviderSettings settings = new ProviderSettings(this);
        if (!settings.isConfigured()) {
            status.setText("provider not configured: open sigil bitwarden provider "
                    + "and set server URL + email first");
            return;
        }
        char[] password = passwordField.getText().toString().toCharArray();
        Integer provider = null;
        String code = null;
        if (twoFactorProviders != null && !twoFactorProviders.isEmpty()) {
            provider = pickTwoFactorProvider(twoFactorProviders);
            if (provider == null) {
                status.setText("unsupported two-factor providers " + twoFactorProviders
                        + " — sigil v1 supports authenticator (0) and email (1)");
                return;
            }
            code = twoFactorField.getText().toString().trim();
        }
        status.setText("unlocking…");
        final Integer providerFinal = provider;
        final String codeFinal = code;
        new Thread(() -> {
            try {
                VaultSession.get().login(this, settings.serverUrl(), settings.email(),
                        password, providerFinal, codeFinal, settings.allowLocalhostHttp());
                Arrays.fill(password, '\0');
                runOnUiThread(this::verifyThenSign);
            } catch (BwApi.TwoFactorRequired e) {
                Arrays.fill(password, '\0');
                twoFactorProviders = e.providers;
                runOnUiThread(() -> {
                    twoFactorField.setVisibility(android.view.View.VISIBLE);
                    status.setText("two-factor required (providers " + e.providers
                            + "): enter code, keep password filled, tap again");
                });
            } catch (Exception e) {
                Arrays.fill(password, '\0');
                Log.e(TAG, "unlock failed", e);
                runOnUiThread(() -> status.setText("unlock FAILED: " + e.getMessage()));
            }
        }).start();
    }

    private Integer pickTwoFactorProvider(List<Integer> providers) {
        if (providers.contains(0)) return 0;
        if (providers.contains(1)) return 1;
        return null;
    }

    private void verifyThenSign() {
        KeyguardManager keyguard = getSystemService(KeyguardManager.class);
        if (keyguard != null && keyguard.isDeviceSecure()) {
            Intent confirm = keyguard.createConfirmDeviceCredentialIntent(
                    "verify to use bitwarden passkey",
                    request.getString(SigilProtocol.KEY_RP_ID));
            if (confirm != null) {
                startActivityForResult(confirm, REQ_DEVICE_CREDENTIAL);
                return;
            }
        }
        String uv = request.getString(SigilProtocol.KEY_USER_VERIFICATION, "");
        if ("required".equals(uv)) {
            fail(SigilProtocol.ERR_UV_FAILED,
                    "user verification required but no secure lock screen");
            return;
        }
        status.setText("WARNING: no lock screen — user-presence only, no UV flag.");
        Log.w(TAG, "no secure lock screen: UP-only signing");
        sign(false);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_DEVICE_CREDENTIAL) return;
        if (resultCode == RESULT_OK) {
            sign(true);
        } else {
            // The keyguard prompt times out fast and reports the same result
            // as a user cancel. Failing here kills the whole browser flow,
            // so stay on this screen with the request alive: one tap on
            // "unlock and sign" re-shows the prompt. The cancel button
            // below is the clean-cancel path.
            verifyAttempts++;
            Log.w(TAG, "device credential not confirmed (attempt " + verifyAttempts
                    + ") — staying on finish screen for retry");
            status.setText("verification timed out or canceled (attempt "
                    + verifyAttempts + ") — nothing was signed. "
                    + "Tap \"unlock and " + (create ? "create passkey" : "sign")
                    + "\" to show the fingerprint prompt again, "
                    + "or cancel to abort.");
        }
    }

    private void sign(boolean userVerified) {
        new Thread(() -> {
            try {
                Intent result = doSign(userVerified);
                runOnUiThread(() -> {
                    setResult(RESULT_OK, result);
                    finish();
                });
            } catch (Exception e) {
                Log.e(TAG, "signing failed", e);
                runOnUiThread(() -> fail(SigilProtocol.ERR_INTERNAL, String.valueOf(e)));
            }
        }).start();
    }

    private Intent doSign(boolean userVerified) throws Exception {
        String rpId = request.getString(SigilProtocol.KEY_RP_ID);
        String origin = request.getString(SigilProtocol.KEY_ORIGIN);
        byte[] challenge = request.getByteArray(SigilProtocol.KEY_CHALLENGE);
        int flags = WebAuthn.FLAG_UP | (userVerified ? WebAuthn.FLAG_UV : 0);
        VaultSession session = VaultSession.get();
        Intent result = new Intent();

        if (create) {
            String userName = request.getString(SigilProtocol.KEY_USER_NAME);
            String displayName = request.getString(SigilProtocol.KEY_USER_DISPLAY_NAME);
            byte[] userHandle = request.getByteArray(SigilProtocol.KEY_USER_ID);
            BwVault.NewCredential created = BwVault.buildCreateCipher(
                    session.userKey(), session.sync().userId, rpId,
                    request.getString(SigilProtocol.KEY_RP_NAME),
                    userName, displayName, userHandle);
            session.api(this, new ProviderSettings(this).allowLocalhostHttp()).createCipher(session.accessToken(), created.cipherPayload);
            session.resync(this, new ProviderSettings(this).allowLocalhostHttp());
            byte[] cose = WebAuthn.coseEs256PublicKey(
                    created.publicKey.getW().getAffineX().toByteArray(),
                    created.publicKey.getW().getAffineY().toByteArray());
            byte[] authData = WebAuthn.authenticatorDataWithAttested(
                    rpId, flags, 0, AAGUID, created.credentialId, cose);
            byte[] clientDataJson = WebAuthn.clientDataJson("webauthn.create", challenge, origin);
            result.putExtra(SigilProtocol.KEY_CREDENTIAL_ID, created.credentialId);
            result.putExtra(SigilProtocol.KEY_CLIENT_DATA_JSON, clientDataJson);
            result.putExtra(SigilProtocol.KEY_ATTESTATION_OBJECT,
                    WebAuthn.attestationObjectNone(authData));
            Log.i(TAG, "created bitwarden credential rpId=" + rpId + " uv=" + userVerified);
            return result;
        }

        String entryId = request.getString(SigilProtocol.KEY_ENTRY_ID);
        BwVault.Credential chosen = null;
        for (BwVault.Credential cred : session.sync().credentials) {
            if (!cred.rpId.equals(rpId)) continue;
            if (entryId == null || "bitwarden-unlock".equals(entryId)
                    || WebAuthn.base64Url(cred.credentialId).equals(entryId)) {
                chosen = cred;
                break;
            }
        }
        if (chosen == null) {
            throw new IllegalStateException("no bitwarden credential for rpId " + rpId);
        }
        if (chosen.reprompt) {
            // v1: master password was just entered to unlock, or session was
            // already unlocked; reprompt enforcement beyond that is batch 2.
            Log.w(TAG, "cipher reprompt set; unlock password already required this session");
        }
        long signCount = chosen.counter == 0 ? 0 : chosen.counter + 1;
        byte[] authData = WebAuthn.authenticatorData(rpId, flags, signCount);
        byte[] clientDataJson = WebAuthn.clientDataJson("webauthn.get", challenge, origin);
        byte[] clientDataHash = request.getByteArray(SigilProtocol.KEY_CLIENT_DATA_HASH);
        byte[] signed = concat(authData,
                clientDataHash != null ? clientDataHash : WebAuthn.sha256(clientDataJson));
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(BwVault.privateKey(chosen));
        signer.update(signed);
        byte[] signature = signer.sign();
        if (chosen.counter > 0) {
            try {
                session.api(this, new ProviderSettings(this).allowLocalhostHttp()).updateCipher(session.accessToken(), chosen.cipherId,
                        BwVault.buildCounterUpdate(chosen, signCount));
            } catch (Exception e) {
                Log.e(TAG, "counter write-back FAILED (assertion still returned): "
                        + e.getMessage());
            }
        }
        result.putExtra(SigilProtocol.KEY_CREDENTIAL_ID, chosen.credentialId);
        result.putExtra(SigilProtocol.KEY_CLIENT_DATA_JSON, clientDataJson);
        result.putExtra(SigilProtocol.KEY_AUTHENTICATOR_DATA, authData);
        result.putExtra(SigilProtocol.KEY_SIGNATURE, signature);
        if (chosen.userHandle != null) {
            result.putExtra(SigilProtocol.KEY_USER_HANDLE, chosen.userHandle);
        }
        Log.i(TAG, "signed assertion rpId=" + rpId + " signCount=" + signCount
                + " uv=" + userVerified + " clientDataHashSource="
                + (clientDataHash != null ? "browser" : "local"));
        return result;
    }

    private void fail(String code, String message) {
        Intent result = new Intent();
        result.putExtra(SigilProtocol.KEY_ERROR_CODE, code);
        result.putExtra(SigilProtocol.KEY_ERROR_MESSAGE, message);
        setResult(RESULT_OK, result);
        finish();
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
