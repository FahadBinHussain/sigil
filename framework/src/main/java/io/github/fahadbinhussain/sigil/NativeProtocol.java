package io.github.fahadbinhussain.sigil;

/**
 * Native-surface bundle keys, layered on top of SigilProtocol's request
 * bundle. Kept in the framework (not protocol/) until the provider-side
 * native origin check lands: a provider answering a native request must
 * accept origin=android:apk-key-hash:... only when surface=native and
 * dalStatus is verified (or the loudly labelled test-bypass), checking
 * callingPackage/callingCertSha256 against the origin hash itself.
 * Until providers implement that, they refuse native requests with
 * origin_mismatch — fail closed, by design, never silently signed.
 */
public final class NativeProtocol {
    private NativeProtocol() {}

    public static final String KEY_SURFACE = "surface";
    public static final String SURFACE_NATIVE = "native";
    public static final String SURFACE_CHROME = "chrome";
    public static final String KEY_CALLING_PACKAGE = "callingPackage";
    /** Uppercase colon-separated SHA-256 of the calling app's signing cert. */
    public static final String KEY_CALLING_CERT_SHA256 = "callingCertSha256";
    /** Raw androidx requestJson, for provider-side re-validation. */
    public static final String KEY_REQUEST_JSON = "requestJson";
    /** "verified" (assetlinks) or "test-bypass" (labelled test RP only). */
    public static final String KEY_DAL_STATUS = "dalStatus";
    public static final String DAL_VERIFIED = "verified";
    public static final String DAL_TEST_BYPASS = "test-bypass";
    public static final String KEY_CANCEL_BEHAVIOR = "cancelBehavior";
    public static final String CANCEL_TO_GOOGLE = "google";
    public static final String CANCEL_TO_APP = "cancellation";

    // Module (in the calling app) <-> picker (framework app) result channel.
    // The module registers a one-shot receiver for ACTION_NATIVE_RESULT
    // suffixed with an unguessable token; the picker broadcasts the outcome
    // to the calling package only.
    public static final String ACTION_NATIVE_RESULT =
            "io.github.fahadbinhussain.sigil.NATIVE_RESULT.";
    public static final String ACTION_NATIVE_CANCEL =
            "io.github.fahadbinhussain.sigil.NATIVE_CANCEL";
    public static final String EXTRA_NATIVE_TOKEN = "nativeToken";
    /** "response" | "error" | "google" | "cancelled" */
    public static final String EXTRA_NATIVE_OUTCOME = "nativeOutcome";
    public static final String OUTCOME_RESPONSE = "response";
    public static final String OUTCOME_ERROR = "error";
    public static final String OUTCOME_GOOGLE = "google";
    public static final String OUTCOME_CANCELLED = "cancelled";
    public static final String EXTRA_RESPONSE_JSON = "responseJson";
    public static final String EXTRA_ERROR_TYPE = "errorType";
    public static final String EXTRA_ERROR_MESSAGE = "errorMessage";
}
