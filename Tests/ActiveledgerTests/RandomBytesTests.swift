#if os(macOS) || os(Linux)
import Foundation
import XCTest

/// `randombytes()` has no way to report a missing random source to its callers,
/// so it must end the process. That cannot happen inside the test process:
/// the C source is compiled here into a small program whose random sources are
/// stand-ins.
final class RandomBytesTests: XCTestCase {
    private static let program = """
        #include <stdio.h>
        #include <string.h>
        #include "randombytes.h"

        int test_getentropy(void *buffer, size_t n) {
            if (!ENTROPY) return -1;
            memset(buffer, 7, n);
            return 0;
        }
        FILE *test_fopen(const char *path, const char *mode) {
            (void)path; (void)mode;
            return NULL;
        }
        int main(void) {
            uint8_t out[300] = {0};
            int result = randombytes(out, sizeof out);
            return result == 0 && out[299] == 7 ? 0 : 3;
        }
        """

    /// Compiles and runs the program, with a random source that works or not.
    private func run(entropy: Bool) throws -> Process {
        let common = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/CPQCommon").path
        let dir = NSTemporaryDirectory() + "al-randombytes-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        try Self.program.write(toFile: dir + "/main.c", atomically: true, encoding: .utf8)

        let compile = Process()
        compile.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        compile.arguments = [
            "cc", "-I", common + "/include", "-DENTROPY=\(entropy ? 1 : 0)",
            "-Dgetentropy=test_getentropy", "-Dfopen=test_fopen",
            dir + "/main.c", common + "/src/randombytes.c", "-o", dir + "/program",
        ]
        try compile.run()
        compile.waitUntilExit()
        XCTAssertEqual(compile.terminationStatus, 0, "the C program did not compile")

        let program = Process()
        program.executableURL = URL(fileURLWithPath: dir + "/program")
        try program.run()
        program.waitUntilExit()
        return program
    }

    func testReturnsZeroWithRandomBytes() throws {
        let program = try run(entropy: true)
        XCTAssertEqual(program.terminationReason, .exit)
        XCTAssertEqual(program.terminationStatus, 0)
    }

    func testEndsTheProcessWithoutRandomBytes() throws {
        let program = try run(entropy: false)
        XCTAssertEqual(program.terminationReason, .uncaughtSignal)
        XCTAssertEqual(program.terminationStatus, SIGABRT)
    }
}
#endif
