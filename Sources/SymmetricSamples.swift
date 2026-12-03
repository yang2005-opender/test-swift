import Foundation
import CryptoKit
import CommonCrypto

struct SymmetricSamples {
    func aesGcmDemo(keyData: Data, message: Data) throws -> AES.GCM.SealedBox {
        let key = SymmetricKey(data: keyData)
        return try AES.GCM.seal(message, using: key)
    }

    func chachaPolyDemo(keyData: Data, message: Data) throws -> ChaChaPoly.SealedBox {
        let key = SymmetricKey(data: keyData)
        return try ChaChaPoly.seal(message, using: key)
    }

    func legacyDesEcbDemo(keyBytes: [UInt8], inputBytes: [UInt8]) {
        var outBytes = [UInt8](repeating: 0, count: inputBytes.count + kCCBlockSizeDES)
        var outLength: size_t = 0
        _ = CCCrypt(
            CCOperation(kCCEncrypt),
            CCAlgorithm(kCCAlgorithmDES),
            CCOptions(kCCOptionECBMode | kCCOptionPKCS7Padding),
            keyBytes,
            kCCKeySizeDES,
            nil,
            inputBytes,
            inputBytes.count,
            &outBytes,
            outBytes.count,
            &outLength
        )
    }

    func legacy3DesCbcDemo(keyBytes: [UInt8], ivBytes: [UInt8], inputBytes: [UInt8]) {
        var outBytes = [UInt8](repeating: 0, count: inputBytes.count + kCCBlockSize3DES)
        var outLength: size_t = 0
        _ = CCCrypt(
            CCOperation(kCCEncrypt),
            CCAlgorithm(kCCAlgorithm3DES),
            CCOptions(kCCOptionPKCS7Padding),
            keyBytes,
            kCCKeySize3DES,
            ivBytes,
            inputBytes,
            inputBytes.count,
            &outBytes,
            outBytes.count,
            &outLength
        )
    }
}
