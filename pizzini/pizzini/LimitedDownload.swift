import Foundation

/// A GET that keeps at most `maxBytes` of the body. The transfer is cancelled
/// the moment the declared or the received length passes the limit, so a
/// hostile or broken host cannot make the app buffer an unbounded download.
/// The body arrives in the blocks the network delivers, off the main actor:
/// reading `URLSession.AsyncBytes` costs one async step per byte.
nonisolated enum LimitedDownload {
    nonisolated struct TooLarge: Error {}

    /// The body is empty for anything but a 2xx answer; it is not read then.
    static func load(_ request: URLRequest, session: URLSession, maxBytes: Int) async throws -> (Data, URLResponse) {
        let receiver = Receiver(maxBytes: maxBytes)
        let task = session.dataTask(with: request)
        // Session level delegate methods the receiver does not implement
        // (redirects, trust) still reach the session's own delegate.
        task.delegate = receiver
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                receiver.start(continuation)
                task.resume()
            }
        } onCancel: {
            task.cancel()
        }
    }

    private nonisolated final class Receiver: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        private let maxBytes: Int
        private let lock = NSLock()
        private var continuation: CheckedContinuation<(Data, URLResponse), any Error>?
        private var body = Data()
        private var response: URLResponse?

        init(maxBytes: Int) {
            self.maxBytes = maxBytes
        }

        func start(_ continuation: CheckedContinuation<(Data, URLResponse), any Error>) {
            lock.withLock { self.continuation = continuation }
        }

        /// The first result counts; the error of our own cancel comes later.
        private func finish(_ result: Result<(Data, URLResponse), any Error>) {
            let waiting = lock.withLock {
                defer { continuation = nil }
                return continuation
            }
            waiting?.resume(with: result)
        }

        func urlSession(
            _ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
                finish(.success((Data(), response)))
                return completionHandler(.cancel)
            }
            if response.expectedContentLength > Int64(maxBytes) {
                finish(.failure(TooLarge()))
                return completionHandler(.cancel)
            }
            lock.withLock { self.response = response }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
            let tooLarge = lock.withLock {
                guard body.count + data.count <= maxBytes else { return true }
                body.append(data)
                return false
            }
            if tooLarge {
                finish(.failure(TooLarge()))
                dataTask.cancel()
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
            let (data, response) = lock.withLock { (body, self.response) }
            if let error {
                finish(.failure(error))
            } else if let response {
                finish(.success((data, response)))
            } else {
                finish(.failure(URLError(.badServerResponse)))
            }
        }
    }
}
