package app.pizzini.android.trust

/**
 * The operator public keys this build trusts, as the raw 32 bytes of the PEM files in the repository root
 * (`operator-key.pub.pem`, `operator-key-slh-dsa.pub.pem`), base64. They are compiled in, not read from a bundled file, and
 * `scripts/check-operator-pins.sh` and `TrustAnchorsTest` fail when a constant and its file disagree.
 *
 * A recovery pair does not exist yet. Until its public halves are in the repository there is nothing to pin, and a log line
 * signed by a recovery key is refused (see [TransparencyLog]).
 */
object TrustAnchors {
    const val OPERATOR_ED25519_B64 = "QlHwZ2S6RoU2B4J7ucPYAZueCIbiJaFZsyVawnhylpg="
    const val OPERATOR_SLH_DSA_B64 = "NH/CXOKZsf1k2y7IAeyKmk5u/Q67J+UefjwqIqLzj1k="
}
