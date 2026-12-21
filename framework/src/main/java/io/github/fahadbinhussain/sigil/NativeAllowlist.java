package io.github.fahadbinhussain.sigil;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Pure parsing for the native-surface opt-in lists. The module intercepts
 * ONLY packages on the allowlist (Vector scope is the outer gate; this is
 * the inner one, checked in-process and logged per app). Test-RP bypass
 * entries are a separate list: an rpId there skips assetlinks verification
 * in the picker, loudly labelled in UI and log — never silent, and only
 * for rpIds the user explicitly typed into framework settings.
 *
 * Format: one entry per line, '#' comments and blank lines ignored.
 */
public final class NativeAllowlist {
    private NativeAllowlist() {}

    /** Test-only default so the sample app works before any settings edit. */
    public static final String TEST_SAMPLE_PACKAGE =
            "io.github.fahadbinhussain.sigil.sample";
    /** Placeholder test RP shipped as the sample default (.invalid TLD). */
    public static final String TEST_PLACEHOLDER_RP_ID = "sigil-test.invalid";

    public static Set<String> parse(String text) {
        Set<String> out = new LinkedHashSet<>();
        if (text == null) return out;
        for (String line : text.split("\\R")) {
            String entry = line.trim();
            int hash = entry.indexOf('#');
            if (hash >= 0) entry = entry.substring(0, hash).trim();
            if (!entry.isEmpty()) out.add(entry);
        }
        return out;
    }

    public static String join(Set<String> entries) {
        return String.join("\n", entries);
    }
}
