package io.github.fahadbinhussain.sigil.protocol;

/**
 * sigil provider protocol v0 (spike). Mirrors the shape of Android 14's
 * CredentialProviderService: a query phase over a bound service (AIDL, no UI,
 * metadata only) and a finish phase in a provider activity (unlock + user
 * verification + signing stay inside the provider; keys never move).
 *
 * Transport payloads are Bundles with the keys below so any password manager
 * can implement the contract without sharing model classes.
 */
public final class SigilProtocol {
    private SigilProtocol() {}

    /** Intent action a provider service declares to be discovered. */
    public static final String ACTION_PROVIDER_SERVICE =
            "io.github.fahadbinhussain.sigil.CredentialProviderService";
    /** Finish-phase actions; the framework sets the target package explicitly. */
    public static final String ACTION_FINISH_GET =
            "io.github.fahadbinhussain.sigil.FINISH_GET";
    public static final String ACTION_FINISH_CREATE =
            "io.github.fahadbinhussain.sigil.FINISH_CREATE";

    public static final String OP_GET = "get";
    public static final String OP_CREATE = "create";

    // Request bundle keys (framework -> provider).
    public static final String KEY_OPERATION = "operation";
    public static final String KEY_RP_ID = "rpId";
    public static final String KEY_RP_NAME = "rpName";
    public static final String KEY_ORIGIN = "origin";
    public static final String KEY_CHALLENGE = "challenge";
    /** SHA-256 of the browser's exact clientDataJSON bytes (Chrome overwrites response clientDataJSON). */
    public static final String KEY_CLIENT_DATA_HASH = "clientDataHash";
    public static final String KEY_USER_VERIFICATION = "userVerification";
    public static final String KEY_MEDIATION = "mediation";
    /** ArrayList<byte[]> of allowed credential ids (get; may be empty). */
    public static final String KEY_ALLOW_CREDENTIAL_IDS = "allowCredentialIds";
    /** ArrayList<byte[]> of excluded credential ids (create; may be empty). */
    public static final String KEY_EXCLUDE_CREDENTIAL_IDS = "excludeCredentialIds";
    public static final String KEY_USER_ID = "userId";
    public static final String KEY_USER_NAME = "userName";
    public static final String KEY_USER_DISPLAY_NAME = "userDisplayName";
    /** int[] of COSE algorithm identifiers the RP accepts (create). */
    public static final String KEY_ALGORITHMS = "algorithms";
    public static final String KEY_ENTRY_ID = "entryId";

    // Native-surface request keys. Wire values must stay identical to the
    // framework's NativeProtocol constants; providers read them from here so
    // the native origin check below is shared, not copied per provider.
    /** "native" for a native app request; absent/"chrome" for Chrome. */
    public static final String KEY_SURFACE = "surface";
    public static final String SURFACE_NATIVE = "native";
    public static final String SURFACE_CHROME = "chrome";
    public static final String KEY_CALLING_PACKAGE = "callingPackage";
    /** Uppercase colon-separated SHA-256 fingerprint of the calling app cert. */
    public static final String KEY_CALLING_CERT_SHA256 = "callingCertSha256";
    /** "verified" (assetlinks) or "test-bypass" (labelled test RP only). */
    public static final String KEY_DAL_STATUS = "dalStatus";
    public static final String DAL_VERIFIED = "verified";
    public static final String DAL_TEST_BYPASS = "test-bypass";

    // Query response bundle keys (provider -> framework).
    /** ArrayList<Bundle> of entries; empty means "not mine". */
    public static final String KEY_ENTRIES = "entries";
    public static final String KEY_ENTRY_TITLE = "title";
    public static final String KEY_ENTRY_SUBTITLE = "subtitle";
    public static final String KEY_ENTRY_TYPE = "type";
    public static final String KEY_ENTRY_LAST_USED = "lastUsed";

    // Finish result bundle keys (provider -> framework).
    public static final String KEY_CREDENTIAL_ID = "credentialId";
    public static final String KEY_CLIENT_DATA_JSON = "clientDataJson";
    public static final String KEY_AUTHENTICATOR_DATA = "authenticatorData";
    public static final String KEY_SIGNATURE = "signature";
    public static final String KEY_USER_HANDLE = "userHandle";
    public static final String KEY_ATTESTATION_OBJECT = "attestationObject";
    public static final String KEY_ERROR_CODE = "errorCode";
    public static final String KEY_ERROR_MESSAGE = "errorMessage";

    // Typed errors (finish phase).
    public static final String ERR_USER_CANCELLED = "user_cancelled";
    public static final String ERR_NO_CREDENTIAL = "no_credential";
    public static final String ERR_PROVIDER_LOCKED = "provider_locked";
    public static final String ERR_ORIGIN_MISMATCH = "origin_mismatch";
    public static final String ERR_UV_FAILED = "uv_failed";
    public static final String ERR_INTERNAL = "internal_error";
}
