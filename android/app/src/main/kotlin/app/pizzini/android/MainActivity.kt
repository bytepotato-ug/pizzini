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

class MainActivity : ComponentActivity() {
    private val graph: AppGraph get() = (application as PizziniApplication).graph

    override fun onCreate(savedInstanceState: Bundle?) {
        // Before anything is drawn: nothing of this app reaches a screenshot, a screen recording, a cast, or the recents
        // thumbnail (docs/ANDROID.md 4.2). Dialogs and popups are separate windows and set the flag themselves.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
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
        graph.ensureLoaded()
        graph.setActivityVisible(true)
    }

    override fun onStop() {
        graph.setActivityVisible(false)
        super.onStop()
    }
}
