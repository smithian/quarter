// pdsswarm-se: Secure Enclave P-256 keys for the pdsswarm daemon.
//
// One JSON request on stdin, one JSON answer on stdout, per run:
//
//   {"op": "create", "presence": bool}
//     -> {"handle": b64, "public": b64}   (dataRepresentation; compressed SEC1)
//   {"op": "sign", "handle": b64, "message": b64, "reason": str}
//     -> {"der": b64}                     (ECDSA over SHA-256(message), DER)
//   on failure -> {"error": str}, exit 1  ("cancelled" if the user dismissed the prompt)
//
// Keys with presence (the rotation key) need Touch ID or the login password on every
// use; never .biometryCurrentSet, so re-enrolling a finger cannot lose DID control.
// Keys without presence (the lease key) are usable after first unlock, so a locked
// but logged-in Mac renews. The Rust side normalizes S and verifies every signature.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

struct Failure: Error {
    let message: String
}

func answer(_ obj: [String: Any], code: Int32) -> Never {
    let data = try! JSONSerialization.data(withJSONObject: obj)
    FileHandle.standardOutput.write(data)
    exit(code)
}

func fail(_ message: String) -> Never {
    answer(["error": message], code: 1)
}

func field(_ req: [String: Any], _ name: String) throws -> String {
    guard let v = req[name] as? String else { throw Failure(message: "missing \(name)") }
    return v
}

func bytes(_ req: [String: Any], _ name: String) throws -> Data {
    guard let d = Data(base64Encoded: try field(req, name)) else {
        throw Failure(message: "\(name) is not base64")
    }
    return d
}

func create(presence: Bool) throws -> [String: Any] {
    guard SecureEnclave.isAvailable else { throw Failure(message: "no Secure Enclave") }
    var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
    if presence { flags.insert(.userPresence) }
    let protection = presence
        ? kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        : kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    var err: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(nil, protection, flags, &err) else {
        throw Failure(message: "access control: \(String(describing: err?.takeRetainedValue()))")
    }
    let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
    return [
        "handle": key.dataRepresentation.base64EncodedString(),
        "public": key.publicKey.compressedRepresentation.base64EncodedString(),
    ]
}

func sign(handle: Data, message: Data, reason: String) throws -> [String: Any] {
    let context = LAContext()
    context.localizedReason = reason
    let key = try SecureEnclave.P256.Signing.PrivateKey(
        dataRepresentation: handle, authenticationContext: context)
    do {
        let sig = try key.signature(for: message)
        return ["der": sig.derRepresentation.base64EncodedString()]
    } catch let e as LAError where e.code == .userCancel || e.code == .appCancel
        || e.code == .systemCancel
    {
        throw Failure(message: "cancelled")
    }
}

let input = FileHandle.standardInput.readDataToEndOfFile()
guard let req = (try? JSONSerialization.jsonObject(with: input)) as? [String: Any] else {
    fail("request is not a JSON object")
}
do {
    switch try field(req, "op") {
    case "create":
        answer(try create(presence: (req["presence"] as? Bool) ?? true), code: 0)
    case "sign":
        answer(
            try sign(
                handle: bytes(req, "handle"), message: bytes(req, "message"),
                reason: field(req, "reason")), code: 0)
    case let op:
        fail("unknown op \(op)")
    }
} catch let f as Failure {
    fail(f.message)
} catch {
    let ns = error as NSError
    if ns.domain == LAErrorDomain
        && [LAError.userCancel.rawValue, LAError.appCancel.rawValue, LAError.systemCancel.rawValue]
            .contains(ns.code)
    {
        fail("cancelled")
    }
    fail("\(error)")
}
