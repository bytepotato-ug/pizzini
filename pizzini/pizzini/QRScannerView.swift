#if os(iOS)
import AVFoundation
import SwiftUI
import UIKit

/// Live camera feed plus a single QR-payload callback. Stops the session
/// after the first decode, so callers don't receive duplicates.
struct QRScannerView: UIViewControllerRepresentable {
    let onScanned: @MainActor (String) -> Void
    let onCancel: @MainActor () -> Void

    func makeUIViewController(context: Context) -> ScannerViewController {
        let vc = ScannerViewController()
        vc.onScanned = onScanned
        vc.onCancel = onCancel
        return vc
    }

    func updateUIViewController(_ uiViewController: ScannerViewController, context: Context) {}
}

final class ScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let cancel = UIButton(type: .system)
    var onScanned: (@MainActor (String) -> Void)?
    var onCancel: (@MainActor () -> Void)?

    private let session = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    /// True once the capture session has been built. Gates
    /// `viewDidAppear` from calling `startRunning()` on a session with
    /// no input — the camera-unavailable states never reach that.
    private var sessionReady = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black

        cancel.setTitle(String(localized: "Cancel", comment: "Button title in the QR scanner screen that closes the scanner"), for: .normal)
        cancel.tintColor = .white
        cancel.backgroundColor = UIColor.black.withAlphaComponent(0.75)
        cancel.layer.cornerRadius = PizziniStyle.field
        cancel.titleLabel?.adjustsFontForContentSizeCategory = true
        cancel.titleLabel?.numberOfLines = 0
        cancel.titleLabel?.font = .preferredFont(forTextStyle: .body)
        cancel.translatesAutoresizingMaskIntoConstraints = false
        cancel.addAction(UIAction { [weak self] _ in
            Task { @MainActor in self?.onCancel?() }
        }, for: .touchUpInside)
        view.addSubview(cancel)
        NSLayoutConstraint.activate([
            cancel.heightAnchor.constraint(greaterThanOrEqualToConstant: PizziniStyle.target),
            cancel.widthAnchor.constraint(greaterThanOrEqualToConstant: 96),
            cancel.trailingAnchor.constraint(lessThanOrEqualTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -20),
            cancel.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 16),
            cancel.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 20),
        ])

        // Camera-permission gate. A denied / restricted camera (the
        // user tapped "Don't Allow", or MDM / Screen Time blocks it)
        // must never leave the user staring at a silent black sheet —
        // every unavailable state gets a legible explanation. The
        // first-launch prompt also fires here, in a controlled moment,
        // rather than from deep inside `configureSession`.
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            startConfiguredSession()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                DispatchQueue.main.async {
                    guard let self else { return }
                    if granted {
                        self.startConfiguredSession()
                    } else {
                        self.showCameraUnavailable(.denied)
                    }
                }
            }
        case .denied, .restricted:
            showCameraUnavailable(.denied)
        @unknown default:
            showCameraUnavailable(.denied)
        }
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard sessionReady, !session.isRunning else { return }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.session.startRunning()
        }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        if session.isRunning {
            session.stopRunning()
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    /// Reason a camera feed could not be shown — drives the
    /// explanatory-view copy.
    private enum CameraUnavailableReason {
        /// Permission denied or restricted by the user / MDM / Screen
        /// Time. Recoverable via Settings.
        case denied
        /// Permission was granted but no usable capture device exists
        /// (no camera, or it could not be added to the session).
        case noDevice
    }

    /// Builds the capture session and, on success, starts it on next
    /// `viewDidAppear`. On any failure renders the explanatory view so
    /// the user is never left with an unexplained black sheet.
    private func startConfiguredSession() {
        guard configureSession() else {
            showCameraUnavailable(.noDevice)
            return
        }
        sessionReady = true
        // `viewDidAppear` may have already fired (permission prompt is
        // async); kick the session if so.
        if isViewLoaded, view.window != nil, !session.isRunning {
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.session.startRunning()
            }
        }
    }

    /// Renders an in-sheet explanation with an "Open Settings" deep
    /// link and a note that a contact can still be added without the
    /// camera (they scan your QR, or you paste their contact card).
    /// Replaces the silent black rectangle for every camera-
    /// unavailable state.
    private func showCameraUnavailable(_ reason: CameraUnavailableReason) {
        let title = UILabel()
        title.text = String(localized: "Camera unavailable", comment: "Headline in the QR scanner screen when the camera cannot be used")
        title.font = .preferredFont(forTextStyle: .title2)
        title.textColor = .white
        title.textAlignment = .center
        title.numberOfLines = 0

        let detail = UILabel()
        switch reason {
        case .denied:
            detail.text = String(localized: "Pizzini needs camera access to scan a contact's QR code. Enable it in Settings, or add a contact without scanning: have them scan your QR code, or paste their contact card into Add Contact.", comment: "Explanation in the QR scanner screen when camera access was denied")
        case .noDevice:
            detail.text = String(localized: "No usable camera was found on this device. You can still add a contact without scanning: have them scan your QR code, or paste their contact card into Add Contact.", comment: "Explanation in the QR scanner screen when the device has no camera")
        }
        detail.font = .preferredFont(forTextStyle: .body)
        detail.textColor = .white
        detail.textAlignment = .center
        detail.numberOfLines = 0

        title.adjustsFontForContentSizeCategory = true
        detail.adjustsFontForContentSizeCategory = true
        title.accessibilityTraits.insert(.header)
        let stack = UIStackView(arrangedSubviews: [title, detail])
        stack.axis = .vertical
        stack.spacing = 12
        stack.alignment = .fill
        stack.translatesAutoresizingMaskIntoConstraints = false

        // The Settings deep link only helps when the camera was
        // explicitly denied/restricted — a missing camera can't be
        // granted in Settings.
        if reason == .denied {
            let openSettings = UIButton(type: .system)
            openSettings.setTitle(String(localized: "Open Settings", comment: "Button title in the QR scanner screen that opens the system Settings app"), for: .normal)
            openSettings.titleLabel?.font = .preferredFont(forTextStyle: .headline)
            openSettings.addAction(UIAction { _ in
                guard let url = URL(string: UIApplication.openSettingsURLString) else { return }
                UIApplication.shared.open(url)
            }, for: .touchUpInside)
            openSettings.titleLabel?.adjustsFontForContentSizeCategory = true
            openSettings.titleLabel?.numberOfLines = 0
            openSettings.tintColor = .white
            openSettings.heightAnchor.constraint(greaterThanOrEqualToConstant: PizziniStyle.target).isActive = true
            stack.addArrangedSubview(openSettings)
        }

        let scroll = UIScrollView()
        scroll.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(scroll)
        scroll.addSubview(stack)
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: cancel.bottomAnchor, constant: 16),
            scroll.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor),
            scroll.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 24),
            scroll.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -24),
            stack.topAnchor.constraint(equalTo: scroll.contentLayoutGuide.topAnchor),
            stack.bottomAnchor.constraint(equalTo: scroll.contentLayoutGuide.bottomAnchor),
            stack.leadingAnchor.constraint(equalTo: scroll.contentLayoutGuide.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: scroll.contentLayoutGuide.trailingAnchor),
            stack.widthAnchor.constraint(equalTo: scroll.frameLayoutGuide.widthAnchor),
        ])
    }

    /// Builds the capture session. Returns `false` — without mutating
    /// any session state the caller relies on — when no usable capture
    /// device exists, so the caller can surface a legible explanation
    /// rather than a black sheet. Assumes camera permission is already
    /// authorized.
    private func configureSession() -> Bool {
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            return false
        }
        session.addInput(input)

        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return false }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
        output.metadataObjectTypes = [.qr]

        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.insertSublayer(layer, at: 0)
        self.previewLayer = layer
        return true
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard
            let object = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
            let value = object.stringValue
        else { return }
        session.stopRunning()
        Task { @MainActor in onScanned?(value) }
    }
}
#else
import SwiftUI

/// The Mac build has no camera and no QR scanner (docs/MAC.md: the Mac is
/// linked from the iPhone, which does the scanning, and contacts are added
/// by pasting a contact link). The two screens that scan are not reachable
/// on a Mac; this stand-in keeps them compiling and, should one ever be
/// shown, closes it at once instead of asking for a camera it cannot have.
struct QRScannerView: View {
    let onScanned: (String) -> Void
    let onCancel: () -> Void

    var body: some View {
        Color.clear
            .frame(width: 1, height: 1)
            .onAppear { onCancel() }
    }
}
#endif
