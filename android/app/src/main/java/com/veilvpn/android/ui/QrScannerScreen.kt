package com.veilvpn.android.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import android.util.Size
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.TorchState
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.FlashOff
import androidx.compose.material.icons.filled.FlashOn
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.Observer
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.veilvpn.android.data.ProfileRepository
import com.veilvpn.android.model.VpnProfile
import kotlinx.coroutines.delay
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

private const val MAX_QR_PAYLOAD_CHARS = 4096

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun QrScannerScreen(
    onProfileScanned: (VpnProfile) -> Unit,
    onCancel: () -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val latestOnProfileScanned by rememberUpdatedState(onProfileScanned)

    BackHandler(onBack = onCancel)

    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    var permissionDeniedOnce by remember { mutableStateOf(false) }
    var torchEnabled by remember { mutableStateOf(false) }
    var hasFlashUnit by remember { mutableStateOf(false) }
    var activeCamera by remember { mutableStateOf<Camera?>(null) }
    var boundProvider by remember { mutableStateOf<ProcessCameraProvider?>(null) }
    var boundAnalysis by remember { mutableStateOf<ImageAnalysis?>(null) }
    var activeAnalyzer by remember { mutableStateOf<WireGuardQrAnalyzer?>(null) }
    var lastError by remember { mutableStateOf<String?>(null) }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasCameraPermission = granted
        if (!granted) permissionDeniedOnce = true
    }

    // Re-check camera permission when returning from Android App Settings
    DisposableEffect(lifecycleOwner, context) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                hasCameraPermission = ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.CAMERA
                ) == PackageManager.PERMISSION_GRANTED
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(Unit) {
        if (!hasCameraPermission) {
            permissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    // Auto-clear transient invalid-QR error feedback after 3 seconds
    LaunchedEffect(lastError) {
        if (lastError != null) {
            delay(3000L)
            lastError = null
        }
    }

    // Keep torch button in sync with real hardware torch state
    DisposableEffect(activeCamera, lifecycleOwner) {
        val cam = activeCamera
        val obs = Observer<Int> { state ->
            torchEnabled = (state == TorchState.ON)
        }
        cam?.cameraInfo?.torchState?.observe(lifecycleOwner, obs)
        onDispose {
            cam?.cameraInfo?.torchState?.removeObserver(obs)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Scan VPN QR Code") },
                navigationIcon = {
                    IconButton(onClick = onCancel) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    if (hasCameraPermission && hasFlashUnit) {
                        IconButton(onClick = {
                            activeCamera?.cameraControl?.enableTorch(!torchEnabled)
                        }) {
                            Icon(
                                imageVector = if (torchEnabled) Icons.Default.FlashOff else Icons.Default.FlashOn,
                                contentDescription = if (torchEnabled) "Turn off flashlight" else "Turn on flashlight"
                            )
                        }
                    }
                }
            )
        }
    ) { padding ->
        if (!hasCameraPermission) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .padding(24.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text(
                    text = "Camera permission is required to scan WireGuard or VeilTLS (HTTPS/443) QR codes.",
                    style = MaterialTheme.typography.bodyLarge,
                    textAlign = TextAlign.Center
                )
                Spacer(Modifier.height(16.dp))
                Button(onClick = { permissionLauncher.launch(Manifest.permission.CAMERA) }) {
                    Text("Grant Camera Permission")
                }
                if (permissionDeniedOnce) {
                    Spacer(Modifier.height(10.dp))
                    OutlinedButton(onClick = {
                        val settingsIntent = Intent(
                            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                            Uri.fromParts("package", context.packageName, null)
                        )
                        runCatching { context.startActivity(settingsIntent) }
                    }) {
                        Text("Open App Settings")
                    }
                }
            }
            return@Scaffold
        }

        val analysisExecutor = remember { Executors.newSingleThreadExecutor() }
        val handled = remember { AtomicBoolean(false) }
        val disposed = remember { AtomicBoolean(false) }
        val mainExecutor = remember(context) { ContextCompat.getMainExecutor(context) }

        DisposableEffect(Unit) {
            onDispose {
                disposed.set(true)
                handled.set(true)
                activeCamera?.cameraControl?.enableTorch(false)
                boundAnalysis?.clearAnalyzer()
                activeAnalyzer?.clear()
                boundProvider?.unbindAll()
                activeCamera = null
                boundAnalysis = null
                activeAnalyzer = null
                boundProvider = null
                analysisExecutor.shutdown()
            }
        }

        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            AndroidView(
                modifier = Modifier.fillMaxSize(),
                factory = { ctx ->
                    val previewView = PreviewView(ctx).apply {
                        scaleType = PreviewView.ScaleType.FILL_CENTER
                    }
                    val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
                    cameraProviderFuture.addListener({
                        if (disposed.get()) return@addListener

                        val cameraProvider = try {
                            cameraProviderFuture.get()
                        } catch (e: Exception) {
                            lastError = "Camera unavailable: ${e.message?.take(120) ?: "unknown error"}"
                            return@addListener
                        }
                        if (disposed.get()) return@addListener

                        val preview = Preview.Builder().build().also {
                            it.surfaceProvider = previewView.surfaceProvider
                        }

                        // Target 1280x720 so dense WireGuard QR codes (Version 10-15) decode cleanly
                        val resolutionSelector = ResolutionSelector.Builder()
                            .setResolutionStrategy(
                                ResolutionStrategy(
                                    Size(1280, 720),
                                    ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER
                                )
                            )
                            .build()

                        val imageAnalysis = ImageAnalysis.Builder()
                            .setResolutionSelector(resolutionSelector)
                            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                            .build()

                        lateinit var analyzer: WireGuardQrAnalyzer
                        analyzer = WireGuardQrAnalyzer { rawQrText ->
                            if (disposed.get() || handled.get()) return@WireGuardQrAnalyzer
                            val parsed = runCatching {
                                require(rawQrText.length <= MAX_QR_PAYLOAD_CHARS) {
                                    "QR payload too large"
                                }
                                ProfileRepository.parseQrPayload(rawQrText)
                            }
                            mainExecutor.execute {
                                if (disposed.get()) return@execute
                                if (parsed.isSuccess) {
                                    if (handled.compareAndSet(false, true)) {
                                        // Stop camera analysis and wipe frame buffers immediately on scan success
                                        imageAnalysis.clearAnalyzer()
                                        analyzer.clear()
                                        latestOnProfileScanned(parsed.getOrThrow())
                                    }
                                } else {
                                    lastError = "Not a valid WireGuard or VeilTLS QR code"
                                }
                            }
                        }

                        imageAnalysis.setAnalyzer(analysisExecutor, analyzer)
                        activeAnalyzer = analyzer

                        try {
                            cameraProvider.unbindAll()
                            val camera = cameraProvider.bindToLifecycle(
                                lifecycleOwner,
                                CameraSelector.DEFAULT_BACK_CAMERA,
                                preview,
                                imageAnalysis
                            )
                            boundProvider = cameraProvider
                            boundAnalysis = imageAnalysis
                            activeCamera = camera
                            hasFlashUnit = camera.cameraInfo.hasFlashUnit()
                        } catch (e: Exception) {
                            imageAnalysis.clearAnalyzer()
                            lastError = "Unable to start camera: ${e.message?.take(120) ?: "unknown error"}"
                        }
                    }, mainExecutor)
                    previewView
                }
            )

            // Viewfinder reticle overlay
            ScannerOverlay(modifier = Modifier.fillMaxSize())

            // Bottom instruction / feedback pill
            Column(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth()
                    .padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text(
                    text = lastError ?: "Point camera at a WireGuard or VeilTLS (HTTPS/443) QR code",
                    color = if (lastError != null) MaterialTheme.colorScheme.error else Color.White,
                    style = MaterialTheme.typography.bodyMedium,
                    textAlign = TextAlign.Center,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier
                        .background(Color(0xCC0B1120), RoundedCornerShape(12.dp))
                        .padding(horizontal = 16.dp, vertical = 10.dp)
                )
            }
        }
    }
}

@Composable
private fun ScannerOverlay(modifier: Modifier = Modifier) {
    val accent = MaterialTheme.colorScheme.primary
    Canvas(
        modifier = modifier.graphicsLayer(compositingStrategy = CompositingStrategy.Offscreen)
    ) {
        val boxSize = size.minDimension * 0.68f
        val left = (size.width - boxSize) / 2f
        val top = (size.height - boxSize) / 2f
        val rect = Rect(left, top, left + boxSize, top + boxSize)

        drawRect(color = Color(0x99000000))
        drawRoundRect(
            color = Color.Transparent,
            topLeft = Offset(rect.left, rect.top),
            size = rect.size,
            cornerRadius = CornerRadius(24f, 24f),
            blendMode = BlendMode.Clear
        )
        drawRoundRect(
            color = accent,
            topLeft = Offset(rect.left, rect.top),
            size = rect.size,
            cornerRadius = CornerRadius(24f, 24f),
            style = Stroke(width = 6f)
        )
    }
}

/**
 * Pure-Java ZXing QR decoder for CameraX YUV_420_888 frames.
 * Safely duplicates the Y-plane buffer, supports arbitrary rowStride & pixelStride,
 * applies cropRect bounds, enables ALSO_INVERTED for dark-terminal `qrencode` QR codes,
 * and falls back from HybridBinarizer to GlobalHistogramBinarizer for dense QR codes.
 */
private class WireGuardQrAnalyzer(
    private val onQrDecoded: (String) -> Unit
) : ImageAnalysis.Analyzer {
    private val reader = MultiFormatReader().apply {
        setHints(
            mapOf(
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                DecodeHintType.TRY_HARDER to true,
                DecodeHintType.ALSO_INVERTED to true
            )
        )
    }

    private val bufLock = Any()
    private var rowBuffer = ByteArray(0)
    private var lastDecodedDigest: ByteArray? = null
    private var lastDecodedMs: Long = 0L

    fun clear() {
        synchronized(bufLock) {
            rowBuffer.fill(0)
            lastDecodedDigest?.fill(0)
            lastDecodedDigest = null
        }
    }

    override fun analyze(image: ImageProxy) {
        try {
            val plane = image.planes.firstOrNull() ?: return
            val width = image.width
            val height = image.height
            val rowStride = plane.rowStride
            val pixelStride = plane.pixelStride
            val buffer = plane.buffer.duplicate()

            val resultText = synchronized(bufLock) {
                val tightSize = width * height
                if (rowBuffer.size < tightSize) {
                    rowBuffer.fill(0)
                    rowBuffer = ByteArray(tightSize)
                }

                if (pixelStride == 1 && rowStride == width) {
                    buffer.rewind()
                    buffer.get(rowBuffer, 0, tightSize)
                } else if (pixelStride == 1) {
                    for (row in 0 until height) {
                        buffer.position(row * rowStride)
                        buffer.get(rowBuffer, row * width, width)
                    }
                } else {
                    var dstIdx = 0
                    for (row in 0 until height) {
                        val rowStart = row * rowStride
                        for (col in 0 until width) {
                            rowBuffer[dstIdx++] = buffer.get(rowStart + col * pixelStride)
                        }
                    }
                }

                val crop = image.cropRect
                val left = crop.left.coerceIn(0, width - 1)
                val top = crop.top.coerceIn(0, height - 1)
                val cropW = crop.width().coerceIn(1, width - left)
                val cropH = crop.height().coerceIn(1, height - top)

                val source = PlanarYUVLuminanceSource(
                    rowBuffer,
                    width,
                    height,
                    left,
                    top,
                    cropW,
                    cropH,
                    false
                )

                try {
                    (tryDecode(BinaryBitmap(HybridBinarizer(source)))
                        ?: tryDecode(BinaryBitmap(GlobalHistogramBinarizer(source))))?.text
                } finally {
                    // Wipe raw grayscale frame bytes immediately so images of private-key QR codes do not linger in RAM
                    rowBuffer.fill(0)
                }
            }

            if (!resultText.isNullOrBlank()) {
                val digest = MessageDigest.getInstance("SHA-256").digest(resultText.toByteArray(Charsets.UTF_8))
                val now = System.currentTimeMillis()
                val shouldDispatch = synchronized(bufLock) {
                    val prev = lastDecodedDigest
                    if (prev == null || !MessageDigest.isEqual(prev, digest) || now - lastDecodedMs > 1500L) {
                        prev?.fill(0)
                        lastDecodedDigest = digest
                        lastDecodedMs = now
                        true
                    } else {
                        false
                    }
                }
                if (shouldDispatch) {
                    onQrDecoded(resultText)
                }
            }
        } catch (_: Exception) {
            // Ignore transient frame extraction errors
        } finally {
            image.close()
        }
    }

    private fun tryDecode(bitmap: BinaryBitmap) = try {
        reader.decodeWithState(bitmap)
    } catch (_: ReaderException) {
        null
    } finally {
        reader.reset()
    }
}
