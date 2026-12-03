import Foundation
import CryptoKit
import Security

struct AsymmetricSamples {
    func ecSigningDemo(message: Data) throws -> (P256.Signing.PrivateKey, P256.Signing.ECDSASignature) {
        let privateKey = P256.Signing.PrivateKey()
        let signature = try privateKey.signature(for: message)
        return (privateKey, signature)
    }

    func ed25519SigningDemo(message: Data) throws -> (Curve25519.Signing.PrivateKey, Data) {
        let privateKey = Curve25519.Signing.PrivateKey()
        let signature = try privateKey.signature(for: message)
        return (privateKey, signature)
    }

    func rsaKeyGenDemo() -> SecKey? {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048
        ]
        var error: Unmanaged<CFError>?
        return SecKeyCreateRandomKey(attributes as CFDictionary, &error)
    }

    func randomBytesDemo(count: Int = 32) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        return bytes
    }
}
