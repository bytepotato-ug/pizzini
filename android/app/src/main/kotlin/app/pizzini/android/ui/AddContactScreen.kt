package app.pizzini.android.ui

import android.Manifest
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.viewmodel.compose.viewModel
import app.pizzini.android.R
import app.pizzini.android.engine.Messaging
import app.pizzini.android.qr.QrCodes
import java.util.concurrent.Executors

/** Add a contact by scanning their QR code (CameraX plus ZXing, no Google services) or by pasting their card text. */
@Composable
fun AddContactScreen(messaging: Messaging, onBack: () -> Unit, onAdded: (String) -> Unit) {
    val vm: AddContactViewModel = viewModel(factory = PizziniViewModelFactory(messaging))
    val state by vm.state.collectAsState()
    val context = LocalContext.current
    var name by rememberSaveable { mutableStateOf("") }
    var clipboardEmpty by remember { mutableStateOf(false) }

    LaunchedEffect(state) {
        (state as? AddState.Done)?.let { onAdded(it.peerHex) }
    }

    ScreenFrame(title = stringResource(R.string.add_contact_a02ce0), onBack = onBack) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
            Text(stringResource(R.string.scan_a_contact_s_qr_code_272a3d), style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            CameraPart(enabled = state == AddState.Idle, onCode = { vm.submit(it, name, inPerson = true) })
            Spacer(Modifier.height(16.dp))
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                label = { Text(stringResource(R.string.name_dcd1d5)) },
                placeholder = { Text(stringResource(R.string.name_e_g_alice_880ffb)) },
            )
            Spacer(Modifier.height(8.dp))
            OutlinedButton(
                onClick = {
                    val text = readClipboard(context)
                    clipboardEmpty = text.isNullOrBlank()
                    if (!clipboardEmpty) vm.submit(text!!, name)
                },
                modifier = Modifier.fillMaxWidth(),
                enabled = state == AddState.Idle,
            ) { Text(stringResource(R.string.paste_contact_from_clipboard_ff7c3b)) }

            val message: String? = when (val s = state) {
                AddState.NotACard -> stringResource(R.string.this_is_not_a_pizzini_contact_900d10)
                AddState.OwnCard -> stringResource(R.string.that_s_your_own_card_72757f)
                AddState.Blocked -> stringResource(R.string.you_blocked_this_contact_424287) + " " + stringResource(R.string.unblock_them_from_settings_9b6828)
                is AddState.Failed -> s.message
                is AddState.AlreadyPaired -> stringResource(R.string.you_re_already_paired_with_a13398, s.name.ifBlank { stringResource(R.string.contact_d3347e, s.idHex.drop(2).take(8)) })
                else -> if (clipboardEmpty) stringResource(R.string.your_clipboard_is_empty_7939cd) else null
            }
            if (message != null) {
                // "Already paired" is not a failure, so it is not drawn in the error colour.
                Text(message, color = if (state is AddState.AlreadyPaired) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = PizziniStyle.inset).semantics { liveRegion = LiveRegionMode.Polite })
                if (state != AddState.Idle) {
                    Button(onClick = { vm.reset(); clipboardEmpty = false }, modifier = Modifier.padding(top = 8.dp)) { Text(stringResource(R.string.try_again_d8b839)) }
                }
            }
            Text(
                stringResource(R.string.they_scan_this_with_pizzini_then_78610f),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 16.dp),
            )
        }
    }
}

private fun readClipboard(context: Context): String? {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    return cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString()
}

@Composable
internal fun CameraPart(enabled: Boolean, onCode: (String) -> Unit) {
    val context = LocalContext.current
    var granted by remember { mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) }
    var refused by rememberSaveable { mutableStateOf(false) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        granted = it
        refused = !it
    }
    if (granted) {
        QrScanner(enabled = enabled, onCode = onCode, modifier = Modifier.fillMaxWidth().height(280.dp))
    } else {
        Column {
            Text(stringResource(R.string.pizzini_needs_camera_access_to_2eac25), style = MaterialTheme.typography.bodyMedium)
            Row(Modifier.padding(top = 8.dp)) {
                Button(onClick = { launcher.launch(Manifest.permission.CAMERA) }) { Text(stringResource(R.string.allow_camera_e18835)) }
                if (refused) {
                    OutlinedButton(onClick = { openAppSettings(context) }, modifier = Modifier.padding(start = 8.dp)) { Text(stringResource(R.string.open_settings_3f9401)) }
                }
            }
        }
    }
}

/** CameraX preview plus an analyzer that feeds the luminance plane of each frame to ZXing. Releases the camera when it leaves the screen. */
@Composable
fun QrScanner(enabled: Boolean, onCode: (String) -> Unit, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val onCodeNow by rememberUpdatedState(onCode)
    val enabledNow by rememberUpdatedState(enabled)
    var unavailable by remember { mutableStateOf(false) }
    val previewView = remember { PreviewView(context).apply { scaleType = PreviewView.ScaleType.FILL_CENTER } }

    DisposableEffect(lifecycleOwner) {
        val executor = Executors.newSingleThreadExecutor()
        val future = ProcessCameraProvider.getInstance(context)
        var provider: ProcessCameraProvider? = null
        future.addListener({
            try {
                val p = future.get()
                provider = p
                val preview = Preview.Builder().build().also { it.surfaceProvider = previewView.surfaceProvider }
                val analysis = ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
                analysis.setAnalyzer(executor) { image ->
                    try {
                        if (enabledNow) {
                            val plane = image.planes[0]
                            val buf = plane.buffer
                            val bytes = ByteArray(buf.remaining())
                            buf.get(bytes)
                            QrCodes.decode(bytes, image.width, image.height, plane.rowStride)?.let { text -> onCodeNow(text) }
                        }
                    } catch (e: Exception) {
                        // A frame that cannot be read is skipped.
                    } finally {
                        image.close()
                    }
                }
                p.unbindAll()
                p.bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            } catch (e: Exception) {
                unavailable = true
            }
        }, ContextCompat.getMainExecutor(context))
        onDispose {
            provider?.unbindAll()
            executor.shutdown()
        }
    }

    Box(modifier, contentAlignment = Alignment.Center) {
        if (unavailable) Text(stringResource(R.string.camera_unavailable_06cc3b), style = MaterialTheme.typography.bodyMedium)
        else AndroidView(factory = { previewView }, modifier = Modifier.fillMaxSize())
    }
}
