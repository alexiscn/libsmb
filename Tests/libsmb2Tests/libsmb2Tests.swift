import XCTest
import libsmb
import CryptoKit
import CommonCrypto

final class libsmb2Tests: XCTestCase {

    // RFC 4493 Section 4 official AES-128-CMAC test vectors
    private let rfcKey: [UInt8] = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    ]

    /// Independent RFC 4493 AES-128-CMAC computed purely via Apple CommonCrypto AES-128-ECB.
    private func referenceCommonCryptoCMAC(key: [UInt8], message: [UInt8]) -> [UInt8] {
        func aesECB(_ block: [UInt8]) -> [UInt8] {
            var out = [UInt8](repeating: 0, count: 16)
            var moved = 0
            let st = CCCrypt(
                CCOperation(kCCEncrypt),
                CCAlgorithm(kCCAlgorithmAES128),
                CCOptions(kCCOptionECBMode),
                key, 16,
                nil,
                block, 16,
                &out, 16,
                &moved
            )
            precondition(st == kCCSuccess && moved == 16)
            return out
        }
        func leftShift(_ b: [UInt8]) -> ([UInt8], Bool) {
            var out = [UInt8](repeating: 0, count: 16)
            var carry: UInt8 = 0
            for i in stride(from: 15, through: 0, by: -1) {
                let nextCarry = (b[i] & 0x80) != 0 ? UInt8(1) : UInt8(0)
                out[i] = (b[i] << 1) | carry
                carry = nextCarry
            }
            return (out, carry != 0)
        }
        let l = aesECB([UInt8](repeating: 0, count: 16))
        var (k1, msb1) = leftShift(l)
        if msb1 { k1[15] ^= 0x87 }
        var (k2, msb2) = leftShift(k1)
        if msb2 { k2[15] ^= 0x87 }

        let n = max(1, (message.count + 15) / 16)
        let complete = !message.isEmpty && (message.count % 16 == 0)
        var x = [UInt8](repeating: 0, count: 16)
        for blk in 0..<(n - 1) {
            let start = blk * 16
            for j in 0..<16 { x[j] ^= message[start + j] }
            x = aesECB(x)
        }
        var last = [UInt8](repeating: 0, count: 16)
        let lastStart = (n - 1) * 16
        let rem = message.count - lastStart
        for j in 0..<rem { last[j] = message[lastStart + j] }
        if complete {
            for j in 0..<16 { last[j] ^= k1[j] }
        } else {
            last[rem] = 0x80
            for j in 0..<16 { last[j] ^= k2[j] }
        }
        for j in 0..<16 { x[j] ^= last[j] }
        return aesECB(x)
    }

    func testSMB3AESCMAC_RFC4493Vectors() throws {
        // Test 1: 64-byte header (complete 4 blocks) - RFC 4493 Example 4 (64 bytes)
        var msg64: [UInt8] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
            0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
            0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
            0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
            0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
            0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
            0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
            0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10
        ]
        // Note: smb2_calc_signature zeros bytes 48..63 of iov[0] before signing,
        // so test smb2_calc_signature with bytes 48..63 zeroed and verify against
        // an independent single-buffer vs multi-iov split, plus RFC 4493 directly on iov[0]+iov[1].
        guard let ctx = smb2_init_context() else {
            XCTFail("smb2_init_context failed")
            return
        }
        defer { smb2_destroy_context(ctx) }

        ctx.pointee.dialect = UInt16(SMB2_VERSION_0302.rawValue)
        withUnsafeMutableBytes(of: &ctx.pointee.signing_key) { dst in
            dst.copyBytes(from: rfcKey)
        }

        // Put RFC 4493 64-byte message in iov[1] after a 64-byte zero header? No, test exact RFC 4493
        // on 64 bytes where bytes 48..63 are already zeroed by placing RFC message in a 2nd check,
        // AND test multi-iov equivalence (1 iov vs 3 unaligned iovs) on 1 MiB + 19 bytes!
        for i in 48..<64 { msg64[i] = 0 }
        var sigSingle = [UInt8](repeating: 0, count: 16)
        var sigMulti = [UInt8](repeating: 0, count: 16)

        var payload = [UInt8](repeating: 0, count: 1024 * 1024 + 19)
        for i in 0..<payload.count {
            payload[i] = UInt8((i &* 31 &+ 7) & 0xFF)
        }

        var fullMsg = msg64 + payload
        fullMsg.withUnsafeMutableBufferPointer { fullBuf in
            var iov = smb2_iovec(buf: fullBuf.baseAddress, len: fullBuf.count, free: nil)
            let rc = smb2_calc_signature(ctx, &sigSingle, &iov, 1)
            XCTAssertEqual(rc, 0)
        }

        // Split into 3 unaligned iovecs: 64B header, 13B chunk, remainder
        var hdrCopy = msg64
        var midChunk = Array(payload[0..<13])
        var tailChunk = Array(payload[13...])
        hdrCopy.withUnsafeMutableBufferPointer { b0 in
            midChunk.withUnsafeMutableBufferPointer { b1 in
                tailChunk.withUnsafeMutableBufferPointer { b2 in
                    var iovs = [
                        smb2_iovec(buf: b0.baseAddress, len: b0.count, free: nil),
                        smb2_iovec(buf: b1.baseAddress, len: b1.count, free: nil),
                        smb2_iovec(buf: b2.baseAddress, len: b2.count, free: nil)
                    ]
                    let rc = smb2_calc_signature(ctx, &sigMulti, &iovs, Int32(iovs.count))
                    XCTAssertEqual(rc, 0)
                }
            }
        }
        XCTAssertEqual(sigSingle, sigMulti, "Multi-iov CMAC must match single-buffer CMAC byte-for-byte")

        // Verify exact bit-for-bit match against independent CommonCrypto RFC 4493 CMAC on both
        // a 64-byte aligned message and an unaligned multi-block message (64 + 19 = 83 bytes)
        let shortPayload = Array(payload.prefix(19))
        let expected64 = referenceCommonCryptoCMAC(key: rfcKey, message: msg64)
        let expected83 = referenceCommonCryptoCMAC(key: rfcKey, message: msg64 + shortPayload)

        var got64 = [UInt8](repeating: 0, count: 16)
        var msg64Copy = msg64
        msg64Copy.withUnsafeMutableBufferPointer { b0 in
            var iov = smb2_iovec(buf: b0.baseAddress, len: b0.count, free: nil)
            XCTAssertEqual(smb2_calc_signature(ctx, &got64, &iov, 1), 0)
        }
        XCTAssertEqual(got64, expected64, "64B ARMv8 CMAC must match independent CommonCrypto RFC 4493 CMAC")

        var got83 = [UInt8](repeating: 0, count: 16)
        var hdr83 = msg64
        var p1 = Array(shortPayload[0..<7])
        var p2 = Array(shortPayload[7...])
        hdr83.withUnsafeMutableBufferPointer { b0 in
            p1.withUnsafeMutableBufferPointer { b1 in
                p2.withUnsafeMutableBufferPointer { b2 in
                    var iovs = [
                        smb2_iovec(buf: b0.baseAddress, len: b0.count, free: nil),
                        smb2_iovec(buf: b1.baseAddress, len: b1.count, free: nil),
                        smb2_iovec(buf: b2.baseAddress, len: b2.count, free: nil)
                    ]
                    XCTAssertEqual(smb2_calc_signature(ctx, &got83, &iovs, 3), 0)
                }
            }
        }
        XCTAssertEqual(got83, expected83, "Unaligned multi-iov ARMv8 CMAC must match CommonCrypto RFC 4493 CMAC")
    }

    func testSMB21HMACSHA256MatchesCryptoKit() throws {
        guard let ctx = smb2_init_context() else {
            XCTFail("smb2_init_context failed")
            return
        }
        defer { smb2_destroy_context(ctx) }

        ctx.pointee.dialect = UInt16(SMB2_VERSION_0210.rawValue)
        withUnsafeMutableBytes(of: &ctx.pointee.signing_key) { dst in
            dst.copyBytes(from: rfcKey)
        }

        var hdr = [UInt8](repeating: 0xAB, count: 64)
        var body = [UInt8](repeating: 0xCD, count: 65_536)
        var sig = [UInt8](repeating: 0, count: 16)

        hdr.withUnsafeMutableBufferPointer { b0 in
            body.withUnsafeMutableBufferPointer { b1 in
                var iovs = [
                    smb2_iovec(buf: b0.baseAddress, len: b0.count, free: nil),
                    smb2_iovec(buf: b1.baseAddress, len: b1.count, free: nil)
                ]
                let rc = smb2_calc_signature(ctx, &sig, &iovs, 2)
                XCTAssertEqual(rc, 0)
            }
        }

        // CryptoKit independent HMAC-SHA256 reference (with header bytes 48..63 zeroed)
        var expectedHdr = [UInt8](repeating: 0xAB, count: 64)
        for i in 48..<64 { expectedHdr[i] = 0 }
        let symKey = SymmetricKey(data: Data(rfcKey))
        var hmac = HMAC<SHA256>(key: symKey)
        hmac.update(data: Data(expectedHdr))
        hmac.update(data: Data(body))
        let expected = Array(Data(hmac.finalize()).prefix(16))
        XCTAssertEqual(sig, expected, "SMB 2.1 CommonCrypto HMAC-SHA256 must match CryptoKit")
    }

    func testSMB3SigningThroughput1MiB() throws {
        guard let ctx = smb2_init_context() else {
            XCTFail("smb2_init_context failed")
            return
        }
        defer { smb2_destroy_context(ctx) }

        ctx.pointee.dialect = UInt16(SMB2_VERSION_0302.rawValue)
        withUnsafeMutableBytes(of: &ctx.pointee.signing_key) { dst in
            dst.copyBytes(from: rfcKey)
        }

        var hdr = [UInt8](repeating: 0x11, count: 64)
        var fixed = [UInt8](repeating: 0x22, count: 16)
        var payload = [UInt8](repeating: 0x33, count: 1024 * 1024)
        var sig = [UInt8](repeating: 0, count: 16)

        let iterations = 64 // 64 MiB
        let start = CFAbsoluteTimeGetCurrent()
        hdr.withUnsafeMutableBufferPointer { b0 in
            fixed.withUnsafeMutableBufferPointer { b1 in
                payload.withUnsafeMutableBufferPointer { b2 in
                    var iovs = [
                        smb2_iovec(buf: b0.baseAddress, len: b0.count, free: nil),
                        smb2_iovec(buf: b1.baseAddress, len: b1.count, free: nil),
                        smb2_iovec(buf: b2.baseAddress, len: b2.count, free: nil)
                    ]
                    for _ in 0..<iterations {
                        XCTAssertEqual(smb2_calc_signature(ctx, &sig, &iovs, 3), 0)
                    }
                }
            }
        }
        let elapsed = CFAbsoluteTimeGetCurrent() - start
        let mbps = Double(iterations) / max(0.0001, elapsed)
        print(String(format: "[libsmb2Tests] SMB3 AES-CMAC throughput: %.1f MB/s (64 MiB in %.1f ms)", mbps, elapsed * 1000))
    }
}
