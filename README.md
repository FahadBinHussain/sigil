# sigil

a generalized passkey credential-provider framework for android 13.

android 14 lets any password manager register as a system passkey provider through credential manager. android 13 has no such service — only google password manager can answer passkey requests. sigil builds that missing switchboard for android 13: a vector (lsposed) module captures webauthn requests, a framework app holds the provider registry and picker, and any password manager can implement the provider protocol (mirroring android 14's credentialproviderservice shape) to answer them. signing keys never leave the provider app. no match falls through to google untouched.

nothing here is hardcoded to one password manager or one site.

## status

spike phase, code landed: vector interception module + framework picker app
(`framework/`), provider protocol (`protocol/`, aidl query phase + finish
activity, mirroring android 14's credentialproviderservice shape), and a
dummy provider with throwaway es256 keys (`dummy-provider/`). unit tests
cover the safeparcel response encoding, cbor, clientdata/authdata layout,
es256 assertion signing, and origin checks. on-device proof is pending —
see [docs/spike-test.md](docs/spike-test.md).

proving two things before any framework commitment:

1. chrome's pre-14 webauthn request can be captured by a vector module hook on android 13.
2. a dummy provider can answer through the proposed protocol and the page accepts it.

either fails, the project stops there.

## docs

- [plan](docs/plan.md) — research, existing-solutions sweep (nobody has built this; verified twice), architecture, security model, phasing.
