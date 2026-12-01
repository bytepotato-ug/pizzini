import Testing

/// Parent suite for every test that touches the on-disk QA log
/// (`Library/Application Support/qa-debug/qa.log`). `.serialized`
/// on a parent also serializes its nested suites, so
/// `QALogClearTests` (which deletes the file) can no longer run in
/// parallel with `QALogTests` (which reads it back). Before this, a
/// full test run failed "record writes a line…" nearly every time
/// while the suite passed alone.
@Suite("QA log file", .serialized)
enum QALogFileSuite {}
