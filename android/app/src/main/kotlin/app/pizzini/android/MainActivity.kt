package app.pizzini.android

import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import app.pizzini.android.ui.PizziniApp
import app.pizzini.android.ui.PizziniTheme
import app.pizzini.android.ui.copiedCard

class MainActivity : ComponentActivity() {
    private val graph: AppGraph get() = (application as PizziniApplication).graph

    override fun onCreate(savedInstanceState: Bundle?) {
        // Before anything is drawn: nothing of this app reaches a screenshot, a screen recording, a cast, or the recents
        // thumbnail (docs/ANDROID.md 4.2). Dialogs and popups are separate windows and set the flag themselves.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // A touch that arrives while another app draws over this window is dropped (dialogs set the same for their own window).
        window.decorView.filterTouchesWhenObscured = true
        if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false)
        if (Build.VERSION.SDK_INT >= 35) window.decorView.contentSensitivity = View.CONTENT_SENSITIVITY_SENSITIVE
        setContent {
            PizziniTheme {
                PizziniApp(graph)
            }
        }
    }

    override fun onStart() {
        super.onStart()
        // The lock decision comes before anything else (docs/ANDROID-APP.md, "App passcode").
        graph.lock.controller.onForegrounded()
        graph.ensureLoaded()
        graph.retryIncompleteWipe()
        graph.setActivityVisible(true)
        // The trial may have ended or a purchase been refunded meanwhile.
        graph.unlock.start()
        graph.unlock.refresh()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        // The clipboard can only be read with focus: an expired copy that could not be checked in the background goes now.
        if (hasFocus) copiedCard.check()
    }

    override fun onStop() {
        // A rotation recreates the activity: that is not a visit to the background and must not lock.
        if (isChangingConfigurations) graph.lock.controller.onConfigurationChange() else graph.lock.controller.onBackgrounded()
        graph.setActivityVisible(false)
        super.onStop()
    }
}
