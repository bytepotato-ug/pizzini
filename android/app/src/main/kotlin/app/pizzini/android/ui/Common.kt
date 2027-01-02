package app.pizzini.android.ui

import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.PlatformTextInputMethodRequest
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import app.pizzini.android.R

@Composable
internal fun ToolbarAction(icon: Int, label: String, onClick: () -> Unit) {
    IconButton(onClick = onClick, modifier = Modifier.size(PizziniStyle.target)) {
        Icon(painterResource(icon), contentDescription = label)
    }
}

/** Shared navigation and content, inside the activity's protected window. */
@Composable
fun ScreenFrame(
    title: String,
    onBack: (() -> Unit)? = null,
    actions: @Composable () -> Unit = {},
    content: @Composable () -> Unit,
) {
    Column(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            if (onBack != null) {
                val backLabel = stringResource(R.string.back_76900f)
                ToolbarAction(R.drawable.ic_back, backLabel, onBack)
            }
            Text(
                title,
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.weight(1f)
                    .padding(start = if (onBack == null) PizziniStyle.small else 0.dp)
                    .heightIn(max = 112.dp)
                    .verticalScroll(rememberScrollState())
                    .semantics { heading() },
            )
            actions()
        }
        Box(Modifier.weight(1f).fillMaxWidth()) { content() }
    }
}

/**
 * A dialog that cannot be screenshotted either: a dialog is a window of its own, and `FLAG_SECURE` of the activity does not
 * cover it (docs/ANDROID.md 4.2: every window, including dialogs and bottom sheets).
 */
/** A secure dialog (not captured by screenshots or the recents view) with a free content slot, for a QR code or a camera. */
@Composable
fun SecureContentDialog(
    title: String?,
    onDismiss: () -> Unit,
    confirm: (@Composable () -> Unit)?,
    dismiss: (@Composable () -> Unit)?,
    content: @Composable () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = title?.let { t -> { Text(t) } },
        text = { FilterObscuredTouches(); content() },
        confirmButton = confirm ?: {},
        dismissButton = dismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
    )
}

@Composable
fun SecureAlertDialog(
    title: String,
    text: String,
    confirm: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { FilterObscuredTouches(); Text(text, modifier = Modifier.verticalScroll(rememberScrollState())) },
        confirmButton = { TextButton(onClick = onConfirm) { Text(confirm) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel_19766e)) } },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
    )
}

/** A dialog with content of its own (a list, a grid, a form), secure like [SecureAlertDialog]. [confirm] is the optional action button. */
@Composable
fun SecureDialog(
    title: String?,
    onDismiss: () -> Unit,
    confirm: (@Composable () -> Unit)? = null,
    content: @Composable () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = title?.let { { Text(it) } },
        text = { FilterObscuredTouches(); content() },
        confirmButton = { confirm?.invoke() },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel_19766e)) } },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
    )
}

/** One entry of [SecureMenuDialog]. */
class MenuEntry(val label: String, val destructive: Boolean = false, val onClick: () -> Unit)

/** A list of actions as a secure dialog (the app has no pop up menus: a pop up is a window that `FLAG_SECURE` would not cover). */
@Composable
fun SecureMenuDialog(title: String?, entries: List<MenuEntry>, onDismiss: () -> Unit) {
    SecureDialog(title = title, onDismiss = onDismiss) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
            for (e in entries) {
                TextButton(onClick = { onDismiss(); e.onClick() }, modifier = Modifier.fillMaxWidth()) {
                    Text(
                        e.label,
                        color = if (e.destructive) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }
    }
}

@Composable
fun CenteredMessage(title: String, body: String? = null, content: @Composable () -> Unit = {}) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(PizziniStyle.page),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(title, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
        if (body != null) Text(body, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center, modifier = Modifier.padding(top = 8.dp))
        content()
    }
}

/**
 * The one text field of the app: what is typed into any of them (a message, a name, a search, a recovery key, a passcode) must
 * not end up in the keyboard's learned words. `TextFieldsTest` fails on a text field built anywhere else.
 */
@Composable
fun PrivateTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    textStyle: TextStyle = LocalTextStyle.current,
    label: (@Composable () -> Unit)? = null,
    placeholder: (@Composable () -> Unit)? = null,
    trailingIcon: (@Composable () -> Unit)? = null,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    keyboardActions: KeyboardActions = KeyboardActions.Default,
    singleLine: Boolean = false,
    maxLines: Int = if (singleLine) 1 else Int.MAX_VALUE,
    minLines: Int = 1,
    shape: Shape = OutlinedTextFieldDefaults.shape,
) {
    NoKeyboardLearning {
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            modifier = modifier,
            enabled = enabled,
            textStyle = textStyle,
            label = label,
            placeholder = placeholder,
            trailingIcon = trailingIcon,
            visualTransformation = visualTransformation,
            keyboardOptions = keyboardOptions,
            keyboardActions = keyboardActions,
            singleLine = singleLine,
            maxLines = maxLines,
            minLines = minLines,
            shape = shape,
        )
    }
}

/**
 * A touch that arrives while another app draws over this window is dropped, so nothing here can be operated through an overlay.
 * The activity sets it for its own window; a dialog is a window of its own and needs it too.
 */
@Composable
private fun FilterObscuredTouches() {
    val view = LocalView.current
    SideEffect { view.rootView.filterTouchesWhenObscured = true }
}

/**
 * The keyboard must not learn from what is typed (`IME_FLAG_NO_PERSONALIZED_LEARNING`, the counterpart of
 * `TextInputHardening.swift`). Compose has no option for the flag, so the text input request is intercepted and the flag is
 * added to the `EditorInfo` of the connection.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun NoKeyboardLearning(content: @Composable () -> Unit) {
    InterceptPlatformTextInput(
        interceptor = { request, nextHandler ->
            nextHandler.startInputMethod(
                object : PlatformTextInputMethodRequest {
                    override fun createInputConnection(outAttributes: EditorInfo): InputConnection {
                        val ic = request.createInputConnection(outAttributes)
                        outAttributes.imeOptions = outAttributes.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                        return ic
                    }
                },
            )
        },
        content = content,
    )
}
