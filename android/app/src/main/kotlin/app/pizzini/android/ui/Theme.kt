package app.pizzini.android.ui

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/** Status fills always carry white text. Keep the seal and primary actions monochrome. */
internal object PizziniStyle {
    val small = 8.dp
    val inset = 12.dp
    val section = 16.dp
    val page = 24.dp
    val target = 48.dp
    val bubble = RoundedCornerShape(16.dp)
    val field = RoundedCornerShape(24.dp)
    val verified = Color(0xFF176640)
    val warning = Color(0xFF8F4505)
    val danger = Color(0xFFA6211F)
    val heading @Composable get() = MaterialTheme.typography.headlineMedium.copy(fontWeight = FontWeight.Bold)
    val status @Composable get() = MaterialTheme.typography.labelLarge
}

private val Light = lightColorScheme(
    primary = Color.Black,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE9E9E9),
    onPrimaryContainer = Color.Black,
    secondary = Color(0xFF444444),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFEFEFEF),
    onSecondaryContainer = Color.Black,
    background = Color.White,
    onBackground = Color.Black,
    surface = Color.White,
    onSurface = Color.Black,
    surfaceVariant = Color(0xFFF1F1F1),
    onSurfaceVariant = Color(0xFF444444),
    outline = Color(0xFF777777),
    error = Color(0xFFB3261E),
    onError = Color.White,
)

private val Dark = darkColorScheme(
    primary = Color.White,
    onPrimary = Color.Black,
    primaryContainer = Color(0xFF2A2A2A),
    onPrimaryContainer = Color.White,
    secondary = Color(0xFFCCCCCC),
    onSecondary = Color.Black,
    secondaryContainer = Color(0xFF262626),
    onSecondaryContainer = Color.White,
    background = Color.Black,
    onBackground = Color.White,
    surface = Color.Black,
    onSurface = Color.White,
    surfaceVariant = Color(0xFF1C1C1C),
    onSurfaceVariant = Color(0xFFCCCCCC),
    outline = Color(0xFF8A8A8A),
    error = Color(0xFFF2B8B5),
    onError = Color.Black,
)

@Composable
fun PizziniTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val base = if (dark) Dark else Light
    // Reserve the device accent for search highlights and other secondary emphasis.
    val scheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        val context = LocalContext.current
        val accent = if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        base.copy(tertiary = accent.tertiary, onTertiary = accent.onTertiary)
    } else base
    MaterialTheme(colorScheme = scheme, content = content)
}
