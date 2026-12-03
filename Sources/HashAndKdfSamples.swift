import Foundation
import CryptoKit
import CommonCrypto

struct HashAndKdfSamples {
    func digestDemos(data: Data) {
        _ = Insecure.MD5.hash(data: data)
        _ = Insecure.SHA1.hash(data: data)
        _ = SHA256.hash(data: data)
        _ = SHA512.hash(data: data)
    }

    func hkdfDemo(ikm: Data, salt: Data, info: Data) -> SymmetricKey {
        let inputKey = SymmetricKey(data: ikm)
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: inputKey,
            salt: salt,
            info: info,
            outputByteCount: 32
        )
    }

    func pbkdf2Demo(password: String, saltBytes: [UInt8]) {
        var derivedKey = [UInt8](repeating: 0, count: 32)
        _ = CCKeyDerivationPBKDF(
            CCPBKDFAlgorithm(kCCPBKDF2),
            password,
            password.utf8.count,
            saltBytes,
            saltBytes.count,
            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
            100_000,
            &derivedKey,
            derivedKey.count
        )
    }
}
