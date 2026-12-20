package io.github.fahadbinhussain.sigil.protocol;

import android.os.Bundle;

/**
 * Query phase of the sigil provider protocol. No UI, no unlock, metadata
 * only; must answer fast. Return a Bundle with SigilProtocol.KEY_ENTRIES
 * (ArrayList<Bundle>); an empty list means "not mine".
 */
interface ISigilProvider {
    Bundle beginGetCredential(in Bundle request);
    Bundle beginCreateCredential(in Bundle request);
}
