// SPDX-License-Identifier: Apache-2.0
//
// PqseBridge.swift: the C ABI between the `pqse` Rust crate and Apple's CryptoKit,
// LocalAuthentication and Security frameworks. `build.rs` compiles this file into a static
// library; `src/apple/ffi.rs` declares the same functions on the Rust side.
//
// Contract:
//  * Every export is `@c public`, synchronous, and never throws across the boundary.
//  * Rust owns every buffer. Swift checks lengths and pointers first, then writes at most the
//    stated capacity. Swift never allocates memory that Rust must free.
//  * A failure returns a non-zero status and fills the Rust-owned `RawErr` (layout below) with
//    the whole NSError chain: one (domain id, code) pair per level, plus readable text. Rust
//    classifies the failure from those numbers (src/apple/error.rs).
//  * An LAContext crosses the boundary as an opaque pointer holding one retain
//    (`Unmanaged.passRetained`). Rust releases it exactly once with `pqse_lacontext_release`.

import CryptoKit
import CryptoTokenKit
import Foundation
import LocalAuthentication
import Security

// MARK: - Sizes, status codes and domain ids shared with Rust (src/apple/ffi.rs)

private let pkLen = 2592
private let sigLen = 4627
private let seedLen = 32
private let p384PkLen = 97  // uncompressed point: 0x04, X, Y
private let p384SkLen = 48
private let defaultReason = "use a post-quantum signing key"

private enum Status {
    static let ok: Int32 = 0
    static let error: Int32 = 1  // classified on the Rust side from the chain
    static let invalidArgument: Int32 = 2
    static let bufferTooSmall: Int32 = 3
    static let timeout: Int32 = 4
    static let unavailable: Int32 = 5
    static let otherKey: Int32 = 6  // a key blob gave a key with another public key than stated
}

private enum Domain {
    static let localAuthentication: Int32 = 1
    static let cryptoTokenKit: Int32 = 2
    static let osStatus: Int32 = 3
    static let cryptoKit: Int32 = 4
    static let bridge: Int32 = 5
    static let mach: Int32 = 6
    static let posix: Int32 = 7
    static let cocoa: Int32 = 8
    static let coreCrypto: Int32 = 9
    static let other: Int32 = 99
}

// Byte offsets of `RawErr` (asserted on the Rust side with `offset_of!`).
private enum ErrLayout {
    static let status = 0  // i32
    static let levels = 4  // i32
    static let domains = 8  // [i32; 8]
    static let codes = 40  // [i64; 8]
    static let textLen = 104  // u32
    static let text = 112  // [u8; 1024]
    static let maxLevels = 8
    static let textCap = 1024
}

// MARK: - Errors

private struct BridgeError: Error {
    let status: Int32
    let message: String

    static func invalid(_ message: String) -> BridgeError {
        BridgeError(status: Status.invalidArgument, message: message)
    }
    static func unavailable(_ message: String) -> BridgeError {
        BridgeError(status: Status.unavailable, message: message)
    }
    static func failure(_ message: String) -> BridgeError {
        BridgeError(status: Status.error, message: message)
    }
}

private func domainId(_ domain: String) -> Int32 {
    switch domain {
    case LAError.errorDomain: return Domain.localAuthentication
    case TKError.errorDomain: return Domain.cryptoTokenKit
    case NSOSStatusErrorDomain: return Domain.osStatus
    case NSMachErrorDomain: return Domain.mach
    case NSPOSIXErrorDomain: return Domain.posix
    case NSCocoaErrorDomain: return Domain.cocoa
    default: return Domain.other
    }
}

/// Flattens an error and everything under it (NSUnderlyingErrorKey and
/// NSMultipleUnderlyingErrorsKey, breadth first) into (domain id, code) pairs plus text.
private func describe(_ error: Error) -> (pairs: [(Int32, Int64)], text: String) {
    var pairs: [(Int32, Int64)] = []
    var parts: [String] = []
    var queue: [Error] = [error]
    while !queue.isEmpty && pairs.count < ErrLayout.maxLevels {
        let e = queue.removeFirst()
        if let b = e as? BridgeError {
            pairs.append((Domain.bridge, Int64(b.status)))
            parts.append("pqse-bridge (\(b.status)): \(b.message)")
        } else if let ck = e as? CryptoKitError {
            var inner: Int32? = nil
            let code: Int64
            switch ck {
            case .incorrectKeySize: code = 1
            case .incorrectParameterSize: code = 2
            case .authenticationFailure: code = 3
            case .underlyingCoreCryptoError(let c):
                code = 4
                inner = c
            case .wrapFailure: code = 5
            case .unwrapFailure: code = 6
            case .invalidParameter: code = 7
            @unknown default: code = 99
            }
            pairs.append((Domain.cryptoKit, code))
            parts.append("CryptoKitError (\(code)): \(ck)")
            if let inner {
                pairs.append((Domain.coreCrypto, Int64(inner)))
                parts.append("corecrypto (\(inner))")
            }
        } else {
            let ns = e as NSError
            pairs.append((domainId(ns.domain), Int64(ns.code)))
            var s = "\(ns.domain) (\(ns.code)): \(ns.localizedDescription)"
            if let debug = ns.userInfo[NSDebugDescriptionErrorKey] as? String,
                !debug.isEmpty, debug != ns.localizedDescription
            {
                // Apple's debug text can name the key by its id (kid=...): pqse leaves it out,
                // so that error output can be shared without it.
                let shown = debug.replacingOccurrences(
                    of: "kid=[0-9A-Fa-f]+", with: "kid=…", options: .regularExpression)
                s += " [\(shown)]"
            }
            parts.append(s)
            if let u = ns.userInfo[NSUnderlyingErrorKey] as? Error { queue.append(u) }
            if let us = ns.userInfo[NSMultipleUnderlyingErrorsKey] as? [Error] {
                queue.append(contentsOf: us)
            }
        }
    }
    return (pairs, parts.joined(separator: " ⟶ "))
}

private func writeErr(
    _ out: UnsafeMutableRawPointer?, status: Int32, pairs: [(Int32, Int64)], text: String
) {
    guard let out else { return }
    out.storeBytes(of: status, toByteOffset: ErrLayout.status, as: Int32.self)
    let n = min(pairs.count, ErrLayout.maxLevels)
    out.storeBytes(of: Int32(n), toByteOffset: ErrLayout.levels, as: Int32.self)
    for i in 0..<n {
        out.storeBytes(of: pairs[i].0, toByteOffset: ErrLayout.domains + 4 * i, as: Int32.self)
        out.storeBytes(of: pairs[i].1, toByteOffset: ErrLayout.codes + 8 * i, as: Int64.self)
    }
    let bytes = Array(text.utf8.prefix(ErrLayout.textCap))
    out.storeBytes(of: UInt32(bytes.count), toByteOffset: ErrLayout.textLen, as: UInt32.self)
    bytes.withUnsafeBytes { src in
        if let base = src.baseAddress, src.count > 0 {
            (out + ErrLayout.text).copyMemory(from: base, byteCount: src.count)
        }
    }
}

private func fail(_ out: UnsafeMutableRawPointer?, _ error: Error, status: Int32? = nil) -> Int32 {
    let s = status ?? (error as? BridgeError)?.status ?? Status.error
    let d = describe(error)
    writeErr(out, status: s, pairs: d.pairs, text: d.text)
    return s
}

private func succeed(_ out: UnsafeMutableRawPointer?) -> Int32 {
    writeErr(out, status: Status.ok, pairs: [], text: "")
    return Status.ok
}

// MARK: - Argument helpers

private func bytes(_ p: UnsafePointer<UInt8>?, _ n: Int, _ what: String) throws -> Data {
    guard n >= 0 else { throw BridgeError.invalid("\(what): negative length \(n)") }
    if n == 0 { return Data() }
    guard let p else { throw BridgeError.invalid("\(what): null pointer for \(n) bytes") }
    return Data(bytes: p, count: n)
}

private func exactly(_ p: UnsafePointer<UInt8>?, _ n: Int, _ expected: Int, _ what: String) throws
    -> Data
{
    guard n == expected else {
        throw BridgeError.invalid("\(what): \(n) bytes, expected \(expected)")
    }
    return try bytes(p, n, what)
}

private func nonNull<T>(_ p: UnsafeMutablePointer<T>?, _ what: String) throws
    -> UnsafeMutablePointer<T>
{
    guard let p else { throw BridgeError.invalid("\(what): null output pointer") }
    return p
}

private func write(_ d: Data, to p: UnsafeMutablePointer<UInt8>, expected: Int, _ what: String)
    throws
{
    guard d.count == expected else {
        throw BridgeError.failure("\(what): got \(d.count) bytes, expected \(expected)")
    }
    d.copyBytes(to: p, count: expected)
}

/// Writes output whose length varies: at most `cap` bytes, with the length in `len` (set also
/// when the buffer is too small).
private func write(
    _ d: Data, to p: UnsafeMutablePointer<UInt8>, cap: Int, len: UnsafeMutablePointer<Int>,
    _ what: String
) throws {
    len.pointee = d.count
    guard d.count <= cap else {
        throw BridgeError(
            status: Status.bufferTooSmall,
            message: "\(what) is \(d.count) bytes, buffer holds \(cap)")
    }
    d.copyBytes(to: p, count: d.count)
}

/// A non-empty key blob.
private func keyBlob(_ p: UnsafePointer<UInt8>?, _ n: Int) throws -> Data {
    let blob = try bytes(p, n, "key blob")
    guard !blob.isEmpty else { throw BridgeError.invalid("key blob is empty") }
    return blob
}

private func laContext(_ h: UnsafeMutableRawPointer?) throws -> LAContext {
    guard let h else { throw BridgeError.invalid("null LAContext handle") }
    return Unmanaged<LAContext>.fromOpaque(h).takeUnretainedValue()
}

/// Builds the key's access control. `.privateKeyUsage` is always added: the Secure Enclave
/// refuses to create a key without it.
private func accessControl(flags: UInt64, protection: Int32) throws -> SecAccessControl {
    let prot: CFString
    switch protection {
    case 0: prot = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    case 1: prot = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    case 2: prot = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
    default: throw BridgeError.invalid("unknown protection class \(protection)")
    }
    var f = SecAccessControlCreateFlags(rawValue: CFOptionFlags(truncatingIfNeeded: flags))
    f.insert(.privateKeyUsage)
    var cfError: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(kCFAllocatorDefault, prot, f, &cfError) else {
        if let e = cfError?.takeRetainedValue() { throw e as Error }
        throw BridgeError.failure("SecAccessControlCreateWithFlags returned nil")
    }
    return ac
}

/// Result slot for LocalAuthentication replies, which arrive on a private queue.
private final class Reply: @unchecked Sendable {
    private let lock = NSLock()
    private var success = false
    private var error: Error?

    func set(_ success: Bool, _ error: Error?) {
        lock.lock()
        self.success = success
        self.error = error
        lock.unlock()
    }

    var value: (Bool, Error?) {
        lock.lock()
        defer { lock.unlock() }
        return (success, error)
    }
}

// MARK: - Availability

@c public func pqse_se_available() -> Bool {
    SecureEnclave.isAvailable
}

/// Can biometry be used right now? `laCode` gets the LAError code when it cannot (0 when it
/// can); `kind` gets 0 none, 1 Touch ID, 2 Face ID, 3 Optic ID, 99 unknown.
@c public func pqse_biometry_status(
    _ laCode: UnsafeMutablePointer<Int64>?, _ kind: UnsafeMutablePointer<Int32>?
) -> Bool {
    autoreleasepool {
        let ctx = LAContext()
        defer { ctx.invalidate() }
        var error: NSError?
        let ok = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        laCode?.pointee = Int64(error?.code ?? 0)
        let k: Int32
        switch ctx.biometryType {
        case .none: k = 0
        case .touchID: k = 1
        case .faceID: k = 2
        case .opticID: k = 3
        @unknown default: k = 99
        }
        kind?.pointee = k
        return ok
    }
}

// MARK: - LAContext handles

/// The text of a dialog. An empty one is replaced: LocalAuthentication requires a non-empty
/// `localizedReason`.
private func reasonText(_ p: UnsafePointer<UInt8>?, _ n: Int) -> String {
    guard let p, n > 0 else { return defaultReason }
    let text = String(decoding: UnsafeBufferPointer(start: p, count: n), as: UTF8.self)
    return text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? defaultReason : text
}

/// Creates an LAContext and returns it with one retain. `reason` is the text of the Touch ID
/// dialog ("<app> is trying to <reason>").
@c public func pqse_lacontext_new(
    _ interactionNotAllowed: Bool, _ reason: UnsafePointer<UInt8>?, _ reasonLen: Int,
    _ showPasswordFallback: Bool, _ reuseUnlockSecs: Double
) -> UnsafeMutableRawPointer? {
    autoreleasepool {
        let ctx = LAContext()
        ctx.interactionNotAllowed = interactionNotAllowed
        ctx.localizedReason = reasonText(reason, reasonLen)
        if !showPasswordFallback { ctx.localizedFallbackTitle = "" }
        let reuse = reuseUnlockSecs.isFinite ? reuseUnlockSecs : 0
        ctx.touchIDAuthenticationAllowableReuseDuration = min(
            max(reuse, 0), LATouchIDAuthenticationMaximumAllowableReuseDuration)
        return Unmanaged.passRetained(ctx).toOpaque()
    }
}

@c public func pqse_lacontext_set_interaction_not_allowed(
    _ h: UnsafeMutableRawPointer?, _ value: Bool
) {
    guard let h else { return }
    Unmanaged<LAContext>.fromOpaque(h).takeUnretainedValue().interactionNotAllowed = value
}

/// Replaces the text of the context's next dialog (see `pqse_lacontext_new`).
@c public func pqse_lacontext_set_reason(
    _ h: UnsafeMutableRawPointer?, _ reason: UnsafePointer<UInt8>?, _ reasonLen: Int
) {
    guard let h else { return }
    Unmanaged<LAContext>.fromOpaque(h).takeUnretainedValue().localizedReason =
        reasonText(reason, reasonLen)
}

/// Cancels any evaluation in progress: its call fails (LA -9). Safe to call from another thread
/// (the Rust watchdog does). It does not end an authentication already granted: measured on
/// macOS 27.2.1 with an ML-DSA-87 key, an authenticated context still signs, without a dialog,
/// after `invalidate()`.
@c public func pqse_lacontext_invalidate(_ h: UnsafeMutableRawPointer?) {
    guard let h else { return }
    Unmanaged<LAContext>.fromOpaque(h).takeUnretainedValue().invalidate()
}

/// Drops the retain taken by `pqse_lacontext_new`. A deallocated context is invalidated.
@c public func pqse_lacontext_release(_ h: UnsafeMutableRawPointer?) {
    guard let h else { return }
    Unmanaged<LAContext>.fromOpaque(h).release()
}

/// Authenticates the context for signing with a key whose access control is (flags,
/// protection), without touching any key: `evaluateAccessControl(_, .useKeySign)`. On success
/// the context carries the credential, and later key operations given this context did not
/// prompt again (measured over one `pqse stress` run; how long the credential lasts was not
/// measured).
@c public func pqse_lacontext_evaluate_ac(
    _ h: UnsafeMutableRawPointer?, _ flags: UInt64, _ protection: Int32, _ timeoutSecs: Double,
    _ err: UnsafeMutableRawPointer?
) -> Int32 {
    autoreleasepool {
        do {
            let ctx = try laContext(h)
            let ac = try accessControl(flags: flags, protection: protection)
            let reason = ctx.localizedReason.isEmpty ? defaultReason : ctx.localizedReason
            let reply = Reply()
            let done = DispatchSemaphore(value: 0)
            ctx.evaluateAccessControl(ac, operation: .useKeySign, localizedReason: reason) {
                success, error in
                reply.set(success, error)
                done.signal()
            }
            let limit = timeoutSecs.isFinite && timeoutSecs > 0 ? timeoutSecs : 60
            if done.wait(timeout: .now() + limit) == .timedOut {
                ctx.invalidate()
                _ = done.wait(timeout: .now() + 5)
                let (_, error) = reply.value
                return fail(
                    err, error ?? BridgeError.failure("no reply after invalidate"),
                    status: Status.timeout)
            }
            let (success, error) = reply.value
            if success { return succeed(err) }
            throw error ?? BridgeError.failure("evaluateAccessControl failed without an error")
        } catch {
            return fail(err, error)
        }
    }
}

// MARK: - Secure Enclave ML-DSA-87

/// Creates a new ML-DSA-87 key inside the Secure Enclave. Writes the SE-wrapped key blob
/// (`dataRepresentation`, only usable on this Mac's SE) and the 2592-byte public key.
/// `blobLen` always receives the blob size; status 3 means `blobCap` was too small.
@c public func pqse_se_mldsa87_generate(
    _ flags: UInt64, _ protection: Int32,
    _ blobOut: UnsafeMutablePointer<UInt8>?, _ blobCap: Int, _ blobLen: UnsafeMutablePointer<Int>?,
    _ pkOut: UnsafeMutablePointer<UInt8>?, _ err: UnsafeMutableRawPointer?
) -> Int32 {
    autoreleasepool {
        do {
            let blobOut = try nonNull(blobOut, "blob")
            let blobLen = try nonNull(blobLen, "blob length")
            let pkOut = try nonNull(pkOut, "public key")
            guard SecureEnclave.isAvailable else {
                throw BridgeError.unavailable("SecureEnclave.isAvailable is false")
            }
            let ac = try accessControl(flags: flags, protection: protection)
            let key = try SecureEnclave.MLDSA87.PrivateKey(accessControl: ac)
            try write(key.publicKey.rawRepresentation, to: pkOut, expected: pkLen, "public key")
            try write(key.dataRepresentation, to: blobOut, cap: blobCap, len: blobLen, "key blob")
            return succeed(err)
        } catch {
            return fail(err, error)
        }
    }
}

/// Loads a key blob with a non-interactive context and writes its public key. Never prompts.
@c public func pqse_se_mldsa87_public_key(
    _ blob: UnsafePointer<UInt8>?, _ blobLen: Int,
    _ pkOut: UnsafeMutablePointer<UInt8>?, _ err: UnsafeMutableRawPointer?
) -> Int32 {
    autoreleasepool {
        do {
            let pkOut = try nonNull(pkOut, "public key")
            let blobData = try keyBlob(blob, blobLen)
            let ctx = LAContext()
            ctx.interactionNotAllowed = true
            ctx.localizedReason = defaultReason
            defer { ctx.invalidate() }
            let key = try SecureEnclave.MLDSA87.PrivateKey(
                dataRepresentation: blobData, authenticationContext: ctx)
            try write(key.publicKey.rawRepresentation, to: pkOut, expected: pkLen, "public key")
            return succeed(err)
        } catch {
            return fail(err, error)
        }
    }
}

/// Signs with a Secure Enclave key. `la` is always a context owned by Rust, so Rust can cancel
/// a pending Touch ID dialog by invalidating it. `useContextAPI == false` calls
/// `signature(for:)`; true calls `signature(for:context:)` (an empty context is allowed).
@c public func pqse_se_mldsa87_sign(
    _ blob: UnsafePointer<UInt8>?, _ blobLen: Int,
    _ msg: UnsafePointer<UInt8>?, _ msgLen: Int,
    _ ctxBytes: UnsafePointer<UInt8>?, _ ctxLen: Int, _ useContextAPI: Bool,
    _ la: UnsafeMutableRawPointer?,
    _ sigOut: UnsafeMutablePointer<UInt8>?, _ err: UnsafeMutableRawPointer?
) -> Int32 {
    autoreleasepool {
        do {
            let sigOut = try nonNull(sigOut, "signature")
            let ctx = try laContext(la)
            let blobData = try keyBlob(blob, blobLen)
            let message = try bytes(msg, msgLen, "message")
            let context = try bytes(ctxBytes, ctxLen, "context")
            if !useContextAPI && !context.isEmpty {
                throw BridgeError.invalid("context given but useContextAPI is false")
            }
            let key = try SecureEnclave.MLDSA87.PrivateKey(
                dataRepresentation: blobData, authenticationContext: ctx)
            let sig =
                useContextAPI
                ? try key.signature(for: message, context: context)
                : try key.signature(for: message)
            try write(sig, to: sigOut, expected: sigLen, "signature")
            return succeed(err)
        } catch {
            return fail(err, error)
        }
    }
}

// MARK: - Secure Enclave P-384: the classical half of a composite key
//
// Of the elliptic curves, CryptoKit offers only P-256 in the Secure Enclave. `sc_auth
// create-ctk-identity -k p-384-ne` makes P-384 keys there, with the calls used here:
// SecKeyCreateRandomKey, and for each signature SecKeyCreateWithData with the key blob, then
// SecKeyCreateSignature.

/// The attribute that holds the blob of a Secure Enclave key. Security exports it as
/// `kSecAttrTokenOID`, which is in no public header. The value is written out instead of linked:
/// if a later macOS dropped the symbol, pqse would not start at all, not even for ML-DSA-87 keys.
private var tokenOID: CFString { "toid" as CFString }

private func secError(_ e: Unmanaged<CFError>?, _ call: String) -> Error {
    if let e { return e.takeRetainedValue() as Error }
    return BridgeError.failure("\(call) failed without an error")
}

private func p384PublicKey(_ key: SecKey) throws -> Data {
    guard let pub = SecKeyCopyPublicKey(key) else {
        throw BridgeError.failure("SecKeyCopyPublicKey returned nil")
    }
    var error: Unmanaged<CFError>?
    guard let point = SecKeyCopyExternalRepresentation(pub, &error) else {
        throw secError(error, "SecKeyCopyExternalRepresentation")
    }
    return point as Data
}

/// Loads a key blob, which must give the key with public key `expected` (status 6 otherwise). The
/// check is not optional: if macOS ignored `tokenOID`, SecKeyCreateWithData would make a new key
/// and report no error.
private func loadP384(_ blob: Data, publicKey expected: Data, _ context: LAContext) throws -> SecKey
{
    let attributes: [CFString: Any] = [
        kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
        tokenOID: blob,
        kSecUseAuthenticationContext: context,
    ]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateWithData(Data() as CFData, attributes as CFDictionary, &error)
    else { throw secError(error, "SecKeyCreateWithData") }
    guard try p384PublicKey(key) == expected else {
        throw BridgeError(
            status: Status.otherKey, message: "macOS loaded a key with another public key")
    }
    return key
}

/// Creates a P-384 key inside the Secure Enclave. Writes its key blob (only usable on this
/// Mac's Secure Enclave) and its public key, the 97-byte uncompressed point. The key is not
/// stored in the keychain.
@c public func pqse_se_p384_generate(
    _ flags: UInt64, _ protection: Int32,
    _ blobOut: UnsafeMutablePointer<UInt8>?, _ blobCap: Int, _ blobLen: UnsafeMutablePointer<Int>?,
    _ pkOut: UnsafeMutablePointer<UInt8>?, _ err: UnsafeMutableRawPointer?
) -> Int32 {
    autoreleasepool {
        do {
            let blobOut = try nonNull(blobOut, "blob")
            let blobLen = try nonNull(blobLen, "blob length")
            let pkOut = try nonNull(pkOut, "public key")
            guard SecureEnclave.isAvailable else {
                throw BridgeError.unavailable("SecureEnclave.isAvailable is false")
            }
            let privateKey: [CFString: Any] = [
                kSecAttrIsPermanent: false,
                kSecAttrAccessControl: try accessControl(flags: flags, protection: protection),
            ]
            let attributes: [CFString: Any] = [
                kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeySizeInBits: 384,
                kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
                kSecPrivateKeyAttrs: privateKey,
            ]
            var error: Unmanaged<CFError>?
            guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
                throw secError(error, "SecKeyCreateRandomKey")
            }
            guard let blob = (SecKeyCopyAttributes(key) as? [CFString: Any])?[tokenOID] as? Data
            else { throw BridgeError.failure("the new key has no key blob") }
            try write(p384PublicKey(key), to: pkOut, expected: p384PkLen, "public key")
            try write(blob, to: blobOut, cap: blobCap, len: blobLen, "key blob")
            return succeed(err)
        } catch {
            return fail(err, error)
        }
    }
}

/// Loads a key blob with a non-interactive context and checks that it gives the key with public
/// key `pk` (status 6 if not). Never prompts.
@c public func pqse_se_p384_load(
    _ blob: UnsafePointer<UInt8>?, _ blobLen: Int,
    _ pk: UnsafePointer<UInt8>?, _ pkLength: Int, _ err: UnsafeMutableRawPointer?
) -> Int32 {
    autoreleasepool {
        do {
            let blobData = try keyBlob(blob, blobLen)
            let expected = try exactly(pk, pkLength, p384PkLen, "public key")
            let ctx = LAContext()
            ctx.interactionNotAllowed = true
            ctx.localizedReason = defaultReason
            defer { ctx.invalidate() }
            _ = try loadP384(blobData, publicKey: expected, ctx)
            return succeed(err)
        } catch {
            return fail(err, error)
        }
    }
}

/// Signs with a Secure Enclave key: ECDSA over SHA-384 of `msg`, DER. `sigLength` always gets the
/// length; status 3 means `sigCap` was too small. Status 6, and no signature, if the blob does not
/// give the key with public key `pk`. `la` as in `pqse_se_mldsa87_sign`.
@c public func pqse_se_p384_sign(
    _ blob: UnsafePointer<UInt8>?, _ blobLen: Int,
    _ pk: UnsafePointer<UInt8>?, _ pkLength: Int,
    _ msg: UnsafePointer<UInt8>?, _ msgLen: Int,
    _ la: UnsafeMutableRawPointer?,
    _ sigOut: UnsafeMutablePointer<UInt8>?, _ sigCap: Int, _ sigLength: UnsafeMutablePointer<Int>?,
    _ err: UnsafeMutableRawPointer?
) -> Int32 {
    autoreleasepool {
        do {
            let sigOut = try nonNull(sigOut, "signature")
            let sigLength = try nonNull(sigLength, "signature length")
            let ctx = try laContext(la)
            let blobData = try keyBlob(blob, blobLen)
            let expected = try exactly(pk, pkLength, p384PkLen, "public key")
            let message = try bytes(msg, msgLen, "message")
            let key = try loadP384(blobData, publicKey: expected, ctx)
            var error: Unmanaged<CFError>?
            guard
                let sig = SecKeyCreateSignature(
                    key, .ecdsaSignatureMessageX962SHA384, message as CFData, &error)
            else { throw secError(error, "SecKeyCreateSignature") }
            try write(sig as Data, to: sigOut, cap: sigCap, len: sigLength, "signature")
            return succeed(err)
        } catch {
            return fail(err, error)
        }
    }
}

// MARK: - CryptoKit software ML-DSA-87 (corecrypto), used as a reference implementation

/// Public key for the FIPS 204 seed ξ (`MLDSA87.PrivateKey(seedRepresentation:)`).
@c public func pqse_ck_mldsa87_public_key_from_seed(
    _ seed: UnsafePointer<UInt8>?, _ seedLength: Int,
    _ pkOut: UnsafeMutablePointer<UInt8>?, _ err: UnsafeMutableRawPointer?
) -> Int32 {
    autoreleasepool {
        do {
            let pkOut = try nonNull(pkOut, "public key")
            let s = try exactly(seed, seedLength, seedLen, "seed")
            let sk = try MLDSA87.PrivateKey(seedRepresentation: s, publicKey: nil)
            try write(sk.publicKey.rawRepresentation, to: pkOut, expected: pkLen, "public key")
            return succeed(err)
        } catch {
            return fail(err, error)
        }
    }
}

/// Hedged (randomized) signature with the key for seed ξ. CryptoKit has no deterministic mode.
@c public func pqse_ck_mldsa87_sign(
    _ seed: UnsafePointer<UInt8>?, _ seedLength: Int,
    _ msg: UnsafePointer<UInt8>?, _ msgLen: Int,
    _ ctxBytes: UnsafePointer<UInt8>?, _ ctxLen: Int, _ useContextAPI: Bool,
    _ sigOut: UnsafeMutablePointer<UInt8>?, _ err: UnsafeMutableRawPointer?
) -> Int32 {
    autoreleasepool {
        do {
            let sigOut = try nonNull(sigOut, "signature")
            let s = try exactly(seed, seedLength, seedLen, "seed")
            let message = try bytes(msg, msgLen, "message")
            let context = try bytes(ctxBytes, ctxLen, "context")
            if !useContextAPI && !context.isEmpty {
                throw BridgeError.invalid("context given but useContextAPI is false")
            }
            let sk = try MLDSA87.PrivateKey(seedRepresentation: s, publicKey: nil)
            let sig =
                useContextAPI
                ? try sk.signature(for: message, context: context)
                : try sk.signature(for: message)
            try write(sig, to: sigOut, expected: sigLen, "signature")
            return succeed(err)
        } catch {
            return fail(err, error)
        }
    }
}

/// Verifies with `MLDSA87.PublicKey.isValidSignature`. Lengths are checked here first (status 2
/// for a wrong length); contexts longer than 255 bytes are passed to CryptoKit unchanged so
/// that its own handling is what gets tested.
@c public func pqse_ck_mldsa87_verify(
    _ pk: UnsafePointer<UInt8>?, _ pkLength: Int,
    _ msg: UnsafePointer<UInt8>?, _ msgLen: Int,
    _ ctxBytes: UnsafePointer<UInt8>?, _ ctxLen: Int, _ useContextAPI: Bool,
    _ sig: UnsafePointer<UInt8>?, _ sigLength: Int,
    _ validOut: UnsafeMutablePointer<Bool>?, _ err: UnsafeMutableRawPointer?
) -> Int32 {
    autoreleasepool {
        do {
            let validOut = try nonNull(validOut, "verdict")
            validOut.pointee = false
            let pkData = try exactly(pk, pkLength, pkLen, "public key")
            let sigData = try exactly(sig, sigLength, sigLen, "signature")
            let message = try bytes(msg, msgLen, "message")
            let context = try bytes(ctxBytes, ctxLen, "context")
            if !useContextAPI && !context.isEmpty {
                throw BridgeError.invalid("context given but useContextAPI is false")
            }
            let key = try MLDSA87.PublicKey(rawRepresentation: pkData)
            validOut.pointee =
                useContextAPI
                ? key.isValidSignature(sigData, for: message, context: context)
                : key.isValidSignature(sigData, for: message)
            return succeed(err)
        } catch {
            return fail(err, error)
        }
    }
}

// MARK: - CryptoKit software P-384 (corecrypto), used as a reference implementation

/// Public key (uncompressed point) of a P-384 private key given as its big-endian scalar.
@c public func pqse_ck_p384_public_key(
    _ sk: UnsafePointer<UInt8>?, _ skLength: Int,
    _ pkOut: UnsafeMutablePointer<UInt8>?, _ err: UnsafeMutableRawPointer?
) -> Int32 {
    autoreleasepool {
        do {
            let pkOut = try nonNull(pkOut, "public key")
            let key = try P384.Signing.PrivateKey(
                rawRepresentation: exactly(sk, skLength, p384SkLen, "private key"))
            try write(key.publicKey.x963Representation, to: pkOut, expected: p384PkLen, "public key")
            return succeed(err)
        } catch {
            return fail(err, error)
        }
    }
}

/// ECDSA over SHA-384 of `msg`, DER. Randomized.
@c public func pqse_ck_p384_sign(
    _ sk: UnsafePointer<UInt8>?, _ skLength: Int,
    _ msg: UnsafePointer<UInt8>?, _ msgLen: Int,
    _ sigOut: UnsafeMutablePointer<UInt8>?, _ sigCap: Int, _ sigLength: UnsafeMutablePointer<Int>?,
    _ err: UnsafeMutableRawPointer?
) -> Int32 {
    autoreleasepool {
        do {
            let sigOut = try nonNull(sigOut, "signature")
            let sigLength = try nonNull(sigLength, "signature length")
            let key = try P384.Signing.PrivateKey(
                rawRepresentation: exactly(sk, skLength, p384SkLen, "private key"))
            let sig = try key.signature(for: bytes(msg, msgLen, "message"))
            try write(sig.derRepresentation, to: sigOut, cap: sigCap, len: sigLength, "signature")
            return succeed(err)
        } catch {
            return fail(err, error)
        }
    }
}

/// Verifies a DER signature over SHA-384 of `msg` with `P384.Signing.PublicKey`. A key that is no
/// point on the curve and a signature that is not DER are errors (status 2), not verdicts.
@c public func pqse_ck_p384_verify(
    _ pk: UnsafePointer<UInt8>?, _ pkLength: Int,
    _ msg: UnsafePointer<UInt8>?, _ msgLen: Int,
    _ sig: UnsafePointer<UInt8>?, _ sigLength: Int,
    _ validOut: UnsafeMutablePointer<Bool>?, _ err: UnsafeMutableRawPointer?
) -> Int32 {
    autoreleasepool {
        do {
            let validOut = try nonNull(validOut, "verdict")
            validOut.pointee = false
            let point = try exactly(pk, pkLength, p384PkLen, "public key")
            let der = try bytes(sig, sigLength, "signature")
            let message = try bytes(msg, msgLen, "message")
            guard let key = try? P384.Signing.PublicKey(x963Representation: point) else {
                throw BridgeError.invalid("P-384 public key is not a point on the curve")
            }
            guard let signature = try? P384.Signing.ECDSASignature(derRepresentation: der) else {
                throw BridgeError.invalid("signature is not DER of two 48-byte integers")
            }
            validOut.pointee = key.isValidSignature(signature, for: message)
            return succeed(err)
        } catch {
            return fail(err, error)
        }
    }
}
