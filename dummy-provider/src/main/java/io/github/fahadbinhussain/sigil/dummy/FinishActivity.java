package io.github.fahadbinhussain.sigil.dummy;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import io.github.fahadbinhussain.sigil.protocol.SigilProtocol;
import io.github.fahadbinhussain.sigil.protocol.WebAuthn;
import java.security.Signature;
import java.util.Arrays;

/**
 * Finish phase: origin re-check, user verification (device credential when a
 * lock screen exists; loud UP-only warning when it does not), then sign
 * inside this app. The private key never leaves the provider.
 */
public class FinishActivity extends Activity {
    private static final String TAG = "SigilDummy";
    private static final int REQ_DEVICE_CREDENTIAL = 7;
    // "sigil dummy provider" aaguid, fixed for the spike.
    private static final byte[] AAGUID = {
            0x73, 0x69, 0x67, 0x69, 0x6c, 0x2d, 0x64, 0x75,
            0x6d, 0x6d, 0x79, 0x2d, 0x70, 0x72, 0x6f, 0x76};

    private Bundle request;
    private boolean create;
    private TextView status;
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
        title.setText(create ? "create passkey in dummy vault" : "sign in with dummy passkey");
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
            status.setText("ORIGIN MISMATCH — refusing to sign. origin=" + origin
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
        Button confirm = new Button(this);
        confirm.setText(create ? "create dummy passkey" : "sign with dummy key");
        confirm.setOnClickListener(v -> verifyThenSign());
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

    private void verifyThenSign() {
        KeyguardManager keyguard = getSystemService(KeyguardManager.class);
        if (keyguard != null && keyguard.isDeviceSecure()) {
            Intent confirm = keyguard.createConfirmDeviceCredentialIntent(
                    "verify to use dummy passkey",
                    request.getString(SigilProtocol.KEY_RP_ID));
            if (confirm != null) {
                startActivityForResult(confirm, REQ_DEVICE_CREDENTIAL);
                return;
            }
        }
        status.setText("WARNING: no lock screen — signing with user-presence only, "
                + "no user verification. Dummy keys only.");
        Log.w(TAG, "no secure lock screen: UP-only signing for dummy key");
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
            // so stay on this screen with the request alive: one tap on the
            // confirm button re-shows the prompt. The cancel button below
            // is the clean-cancel path.
            verifyAttempts++;
            Log.w(TAG, "device credential not confirmed (attempt " + verifyAttempts
                    + ") — staying on finish screen for retry");
            status.setText("verification timed out or canceled (attempt "
                    + verifyAttempts + ") — nothing was signed. "
                    + "Tap \"" + (create ? "create dummy passkey" : "sign with dummy key")
                    + "\" to show the fingerprint prompt again, "
                    + "or cancel to abort.");
        }
    }

    private void sign(boolean userVerified) {
        try {
            String rpId = request.getString(SigilProtocol.KEY_RP_ID);
            String origin = request.getString(SigilProtocol.KEY_ORIGIN);
            byte[] challenge = request.getByteArray(SigilProtocol.KEY_CHALLENGE);
            int flags = WebAuthn.FLAG_UP | (userVerified ? WebAuthn.FLAG_UV : 0);
            DummyStore store = new DummyStore(this);
            Intent result = new Intent();

            if (create) {
                String userName = request.getString(SigilProtocol.KEY_USER_NAME, "");
                byte[] userHandle = request.getByteArray(SigilProtocol.KEY_USER_ID);
                DummyStore.Credential cred = store.create(rpId, userName, userHandle);
                byte[] cose = WebAuthn.coseEs256PublicKey(
                        cred.publicKey.getW().getAffineX().toByteArray(),
                        cred.publicKey.getW().getAffineY().toByteArray());
                byte[] authData = WebAuthn.authenticatorDataWithAttested(
                        rpId, flags, 0, AAGUID, cred.id, cose);
                byte[] clientDataJson = WebAuthn.clientDataJson(
                        "webauthn.create", challenge, origin);
                result.putExtra(SigilProtocol.KEY_CREDENTIAL_ID, cred.id);
                result.putExtra(SigilProtocol.KEY_CLIENT_DATA_JSON, clientDataJson);
                result.putExtra(SigilProtocol.KEY_ATTESTATION_OBJECT,
                        WebAuthn.attestationObjectNone(authData));
                Log.i(TAG, "created dummy credential for rpId=" + rpId
                        + " uv=" + userVerified);
            } else {
                String entryId = request.getString(SigilProtocol.KEY_ENTRY_ID);
                DummyStore.Credential chosen = null;
                for (DummyStore.Credential cred : store.all()) {
                    if (cred.rpId.equals(rpId)
                            && WebAuthn.base64Url(cred.id).equals(entryId)) {
                        chosen = cred;
                        break;
                    }
                }
                if (chosen == null) {
                    fail(SigilProtocol.ERR_NO_CREDENTIAL,
                            "no dummy credential for entry " + entryId);
                    return;
                }
                long signCount = chosen.signCount + 1;
                byte[] authData = WebAuthn.authenticatorData(rpId, flags, signCount);
                byte[] clientDataJson = WebAuthn.clientDataJson(
                        "webauthn.get", challenge, origin);
                byte[] clientDataHash = request.getByteArray(SigilProtocol.KEY_CLIENT_DATA_HASH);
                byte[] signed = concat(authData,
                        clientDataHash != null ? clientDataHash : WebAuthn.sha256(clientDataJson));
                Signature signer = Signature.getInstance("SHA256withECDSA");
                signer.initSign(chosen.privateKey);
                signer.update(signed);
                byte[] signature = signer.sign();
                store.bumpSignCount(chosen.id);
                result.putExtra(SigilProtocol.KEY_CREDENTIAL_ID, chosen.id);
                result.putExtra(SigilProtocol.KEY_CLIENT_DATA_JSON, clientDataJson);
                result.putExtra(SigilProtocol.KEY_AUTHENTICATOR_DATA, authData);
                result.putExtra(SigilProtocol.KEY_SIGNATURE, signature);
                if (chosen.userHandle != null) {
                    result.putExtra(SigilProtocol.KEY_USER_HANDLE, chosen.userHandle);
                }
                Log.i(TAG, "signed assertion rpId=" + rpId + " signCount=" + signCount
                        + " uv=" + userVerified + " sigBytes=" + signature.length
                        + " clientDataHashSource="
                        + (clientDataHash != null ? "browser" : "local"));
            }
            setResult(RESULT_OK, result);
            finish();
        } catch (Exception e) {
            Log.e(TAG, "signing failed", e);
            fail(SigilProtocol.ERR_INTERNAL, String.valueOf(e));
        }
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
