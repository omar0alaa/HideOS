package com.hideos.keystore

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The Keystore keys behind fingerprint and PIN unlock, shared by the Tauri
 * plugin ([KeystorePlugin]) and the autofill service (which runs without
 * Tauri). The app's Rust code calls [unwrap] over JNI, so its name and
 * signature are part of the contract (kept by consumer-rules.pro).
 */
object KeystoreCrypto {
  private const val ANDROID_KEYSTORE = "AndroidKeyStore"
  private const val TRANSFORMATION = "AES/GCM/NoPadding"
  private const val TAG_BITS = 128

  /** Needs a strong biometric per use; invalidated when fingerprints change. */
  const val FINGERPRINT_ALIAS = "hideos.fingerprint.v1"

  /** No user authentication: the PIN's device secret, the sync key. */
  private val WRAP_ALIASES = mapOf("pin" to "hideos.wrap.pin.v1", "sync" to "hideos.wrap.sync.v1")

  /** No such key: the app's data was restored elsewhere, or it was deleted. */
  class MissingKeyException(message: String) : Exception(message)

  private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

  fun loadKey(alias: String): SecretKey? = keyStore().getKey(alias, null) as? SecretKey

  fun deleteKey(alias: String) {
    val ks = keyStore()
    if (ks.containsAlias(alias)) ks.deleteEntry(alias)
  }

  /** Tries StrongBox first, then the TEE. */
  private fun generate(build: (Boolean) -> KeyGenParameterSpec): SecretKey {
    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
    try {
      generator.init(build(true))
      return generator.generateKey()
    } catch (_: Exception) {
      // No StrongBox (or it refused this key): fall back to the TEE.
    }
    generator.init(build(false))
    return generator.generateKey()
  }

  fun createFingerprintKey(): SecretKey = generate { strongBox ->
    KeyGenParameterSpec.Builder(
      FINGERPRINT_ALIAS,
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    )
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .setUserAuthenticationRequired(true)
      .setInvalidatedByBiometricEnrollment(true)
      .apply {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
          // Every use needs a strong biometric; the device PIN doesn't count.
          setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        }
        // API 28-29: the default validity (-1) already means "a biometric, per use".
        if (strongBox) setIsStrongBoxBacked(true)
      }
      .build()
  }

  private fun createWrapKey(alias: String): SecretKey = generate { strongBox ->
    KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .apply { if (strongBox) setIsStrongBoxBacked(true) }
      .build()
  }

  /** The alias for a wrap purpose, or null for an unknown one. */
  fun wrapAlias(purpose: String): String? = WRAP_ALIASES[purpose]

  private fun aliasFor(purpose: String): String =
    wrapAlias(purpose) ?: throw IllegalArgumentException("Unknown key purpose $purpose")

  /** Returns (iv, ciphertext). Makes the purpose's key on first use. */
  fun wrap(purpose: String, aad: ByteArray, data: ByteArray): Pair<ByteArray, ByteArray> {
    val alias = aliasFor(purpose)
    val key = loadKey(alias) ?: createWrapKey(alias)
    val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
    cipher.updateAAD(aad)
    return Pair(cipher.iv, cipher.doFinal(data))
  }

  /** The caller zeroes the result. Throws AEADBadTagException if edited. */
  @JvmStatic
  fun unwrap(purpose: String, aad: ByteArray, iv: ByteArray, ciphertext: ByteArray): ByteArray {
    val key = loadKey(aliasFor(purpose)) ?: throw MissingKeyException("The key is gone.")
    val cipher = Cipher.getInstance(TRANSFORMATION).apply {
      init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
    }
    cipher.updateAAD(aad)
    return cipher.doFinal(ciphertext)
  }

  /** A new fingerprint key and a cipher for encrypting with it, for the prompt. */
  fun fingerprintEncryptCipher(): Cipher {
    deleteKey(FINGERPRINT_ALIAS)
    return Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, createFingerprintKey()) }
  }

  /**
   * A cipher for decrypting with the fingerprint key, for the prompt's
   * CryptoObject. Deletes an invalidated key, then rethrows.
   */
  fun fingerprintDecryptCipher(iv: ByteArray): Cipher {
    val key = loadKey(FINGERPRINT_ALIAS) ?: throw MissingKeyException("The fingerprint key is gone.")
    try {
      return Cipher.getInstance(TRANSFORMATION).apply {
        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
      }
    } catch (e: KeyPermanentlyInvalidatedException) {
      deleteKey(FINGERPRINT_ALIAS)
      throw e
    }
  }

  /** "missing", "valid" or "invalidated" (a fingerprint was added or all were removed). */
  fun fingerprintKeyState(): String {
    val key = try { loadKey(FINGERPRINT_ALIAS) } catch (_: Exception) { null } ?: return "missing"
    return try {
      // Starting an operation doesn't need the fingerprint; an invalidated key fails here.
      Cipher.getInstance(TRANSFORMATION).init(Cipher.ENCRYPT_MODE, key)
      "valid"
    } catch (_: KeyPermanentlyInvalidatedException) {
      "invalidated"
    } catch (_: Exception) {
      "valid"
    }
  }

  /** "ok", "noneEnrolled", "noHardware" or "unavailable". */
  fun biometricAvailability(context: Context): String =
    when (BiometricManager.from(context).canAuthenticate(BIOMETRIC_STRONG)) {
      BiometricManager.BIOMETRIC_SUCCESS -> "ok"
      BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> "noneEnrolled"
      BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> "noHardware"
      else -> "unavailable"
    }
}
