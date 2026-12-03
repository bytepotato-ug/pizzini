package app.pizzini.android.push

/**
 * The UnifiedPush Android intent protocol (spec AND_3, https://unifiedpush.org/developers/spec/android/), the part this app
 * uses: registration and unregistration towards a distributor app, and the answers it sends back as broadcasts.
 *
 * Why not the library `org.unifiedpush.android:connector` (3.3.6, Apache 2.0, codeberg.org/UnifiedPush/android-connector)?
 * Its POM lists `com.google.crypto.tink:tink` as a runtime dependency (with protobuf below it), for the RFC 8291 payload
 * decryption this app never uses: the relay's wake-up body is a constant, and the app ignores the body of every message.
 * A Google group id in the dependency tree is what the build policy rejects, and it would add a lot of code to a
 * reproducible, strictly verified build. The protocol is a handful of intent actions, so it is implemented here.
 */
object UnifiedPushProtocol {
    // App to distributor.
    const val ACTION_REGISTER = "org.unifiedpush.android.distributor.REGISTER"
    const val ACTION_UNREGISTER = "org.unifiedpush.android.distributor.UNREGISTER"
    const val ACTION_MESSAGE_ACK = "org.unifiedpush.android.distributor.MESSAGE_ACK"

    // Distributor to app.
    const val ACTION_NEW_ENDPOINT = "org.unifiedpush.android.connector.NEW_ENDPOINT"
    const val ACTION_REGISTRATION_FAILED = "org.unifiedpush.android.connector.REGISTRATION_FAILED"
    const val ACTION_UNREGISTERED = "org.unifiedpush.android.connector.UNREGISTERED"
    const val ACTION_MESSAGE = "org.unifiedpush.android.connector.MESSAGE"
    const val ACTION_TEMP_UNAVAILABLE = "org.unifiedpush.android.connector.TEMP_UNAVAILABLE"

    /** The distributor binds this service of ours for a few seconds while it delivers a message (it raises the app's priority). */
    const val ACTION_RAISE_TO_FOREGROUND = "org.unifiedpush.android.connector.RAISE_TO_FOREGROUND"

    /** The dummy broadcast whose PendingIntent tells the distributor who we are on Android before 14. */
    const val ACTION_DUMMY_APP = "org.unifiedpush.dummy_app"

    const val EXTRA_TOKEN = "token"
    const val EXTRA_ENDPOINT = "endpoint"
    const val EXTRA_ID = "id"
    const val EXTRA_REASON = "reason"
    const val EXTRA_PI = "pi"
    const val EXTRA_APPLICATION = "application"
    const val EXTRA_FEATURES = "features"

    /** The token is unguessable: 128 random bits as 32 hex digits (spec: at most 100 bytes). */
    const val TOKEN_BYTES = 16

    /** An endpoint longer than this is not one the relay accepts (docs/PROTOCOL.md 7.10a). */
    const val MAX_ENDPOINT_BYTES = 512
}
