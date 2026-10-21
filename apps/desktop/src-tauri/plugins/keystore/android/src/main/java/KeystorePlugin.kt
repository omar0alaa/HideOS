package com.hideos.keystore

import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.os.PersistableBundle
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.provider.Settings
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.util.Base64
import android.view.autofill.AutofillManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher

private const val CLIP_LABEL = "HideOS"

@InvokeArg
class PromptArgs {
  var title: String = "Unlock HideOS"
  var subtitle: String? = null
  var cancel: String = "Use master password"
}

@InvokeArg
class FingerprintEncryptArgs {
  lateinit var aad: String
  lateinit var data: String
  var prompt: PromptArgs = PromptArgs()
}

@InvokeArg
class FingerprintDecryptArgs {
  lateinit var aad: String
  lateinit var iv: String
  lateinit var ciphertext: String
  var prompt: PromptArgs = PromptArgs()
}

@InvokeArg
class WrapArgs {
  lateinit var purpose: String
  lateinit var aad: String
  lateinit var data: String
}

@InvokeArg
class UnwrapArgs {
  lateinit var purpose: String
  lateinit var aad: String
  lateinit var iv: String
  lateinit var ciphertext: String
}

@InvokeArg
class PurposeArgs {
  lateinit var purpose: String
}

@InvokeArg
class CopyArgs {
  lateinit var text: String
}

@InvokeArg
class MulticastArgs {
  var acquire: Boolean = false
}

@InvokeArg
class UriFileArgs {
  lateinit var uri: String
  lateinit var path: String
}

@InvokeArg
class UriArgs {
  lateinit var uri: String
}

/** A Keystore operation failed in a way the Rust side wants to tell apart. */
private class Rejection(val code: String, message: String) : Exception(message)

@TauriPlugin
class KeystorePlugin(private val activity: Activity) : Plugin(activity) {
  private var multicastLock: WifiManager.MulticastLock? = null
  /** When our last copy reached the clipboard, to tell it from a later copy. */
  private var copiedAt: Long = 0

  private fun b64(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)
  private fun unb64(s: String): ByteArray = Base64.decode(s, Base64.NO_WRAP)

  private fun wrapAlias(purpose: String): String =
    KeystoreCrypto.wrapAlias(purpose) ?: throw Rejection("invalid", "Unknown key purpose $purpose")

  private fun reject(invoke: Invoke, e: Exception) {
    when (e) {
      is Rejection -> invoke.reject(e.message, e.code)
      is AEADBadTagException -> invoke.reject("The stored data doesn't match its key.", "tampered")
      is KeyPermanentlyInvalidatedException -> invoke.reject("The key was invalidated.", "invalidated")
      is KeystoreCrypto.MissingKeyException -> invoke.reject(e.message, "missing")
      else -> invoke.reject(e.message ?: e.javaClass.simpleName, "failed")
    }
  }

  // --- Fingerprint ----------------------------------------------------------

  @Command
  fun fingerprintStatus(invoke: Invoke) {
    invoke.resolve(
      JSObject()
        .put("availability", KeystoreCrypto.biometricAvailability(activity))
        .put("key", KeystoreCrypto.fingerprintKeyState()),
    )
  }

  /** Makes a new key, then encrypts `data` with it once the user touches the sensor. */
  @Command
  fun fingerprintEncrypt(invoke: Invoke) {
    try {
      val args = invoke.parseArgs(FingerprintEncryptArgs::class.java)
      if (KeystoreCrypto.biometricAvailability(activity) != "ok") {
        throw Rejection("unavailable", "No fingerprint is set up on this phone.")
      }
      val cipher = KeystoreCrypto.fingerprintEncryptCipher()
      authenticate(invoke, cipher, args.prompt) { c ->
        c.updateAAD(unb64(args.aad))
        val plain = unb64(args.data)
        try {
          val sealed = c.doFinal(plain)
          JSObject().put("iv", b64(c.iv)).put("ciphertext", b64(sealed))
        } finally {
          plain.fill(0)
        }
      }
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }

  @Command
  fun fingerprintDecrypt(invoke: Invoke) {
    try {
      val args = invoke.parseArgs(FingerprintDecryptArgs::class.java)
      val cipher = try {
        KeystoreCrypto.fingerprintDecryptCipher(unb64(args.iv))
      } catch (e: KeyPermanentlyInvalidatedException) {
        throw Rejection("invalidated", "A fingerprint was added or removed on this phone.")
      }
      authenticate(invoke, cipher, args.prompt) { c ->
        c.updateAAD(unb64(args.aad))
        val plain = c.doFinal(unb64(args.ciphertext))
        try {
          JSObject().put("data", b64(plain))
        } finally {
          plain.fill(0)
        }
      }
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }

  @Command
  fun fingerprintDelete(invoke: Invoke) {
    try {
      KeystoreCrypto.deleteKey(KeystoreCrypto.FINGERPRINT_ALIAS)
      invoke.resolve()
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }

  /** Shows BiometricPrompt bound to `cipher`; `onSuccess` runs with the unlocked cipher. */
  private fun authenticate(invoke: Invoke, cipher: Cipher, prompt: PromptArgs, onSuccess: (Cipher) -> JSObject) {
    val host = activity as? FragmentActivity
      ?: throw Rejection("unavailable", "Fingerprint prompts need a FragmentActivity.")
    host.runOnUiThread {
      try {
        val callback = object : BiometricPrompt.AuthenticationCallback() {
          override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
            val unlocked = result.cryptoObject?.cipher
            if (unlocked == null) {
              invoke.reject("The fingerprint prompt returned no key.", "failed")
              return
            }
            try {
              invoke.resolve(onSuccess(unlocked))
            } catch (e: Exception) {
              reject(invoke, e)
            }
          }

          override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
            val code = when (errorCode) {
              BiometricPrompt.ERROR_USER_CANCELED,
              BiometricPrompt.ERROR_NEGATIVE_BUTTON,
              BiometricPrompt.ERROR_CANCELED -> "cancelled"
              BiometricPrompt.ERROR_LOCKOUT -> "lockout"
              BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> "lockoutPermanent"
              BiometricPrompt.ERROR_NO_BIOMETRICS -> "noneEnrolled"
              BiometricPrompt.ERROR_HW_NOT_PRESENT,
              BiometricPrompt.ERROR_HW_UNAVAILABLE -> "unavailable"
              else -> "failed"
            }
            invoke.reject(errString.toString(), code)
          }
          // onAuthenticationFailed (a finger that doesn't match): the prompt stays open.
        }
        val info = BiometricPrompt.PromptInfo.Builder()
          .setTitle(prompt.title)
          .apply { prompt.subtitle?.let { setSubtitle(it) } }
          .setNegativeButtonText(prompt.cancel)
          .setAllowedAuthenticators(BIOMETRIC_STRONG)
          .setConfirmationRequired(false)
          .build()
        BiometricPrompt(host, ContextCompat.getMainExecutor(host), callback)
          .authenticate(info, BiometricPrompt.CryptoObject(cipher))
      } catch (e: Exception) {
        reject(invoke, e)
      }
    }
  }

  // --- Wrapping without user authentication ---------------------------------

  @Command
  fun wrap(invoke: Invoke) {
    try {
      val args = invoke.parseArgs(WrapArgs::class.java)
      wrapAlias(args.purpose)
      val plain = unb64(args.data)
      try {
        val (iv, sealed) = KeystoreCrypto.wrap(args.purpose, unb64(args.aad), plain)
        invoke.resolve(JSObject().put("iv", b64(iv)).put("ciphertext", b64(sealed)))
      } finally {
        plain.fill(0)
      }
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }

  @Command
  fun unwrap(invoke: Invoke) {
    try {
      val args = invoke.parseArgs(UnwrapArgs::class.java)
      wrapAlias(args.purpose)
      val plain = KeystoreCrypto.unwrap(args.purpose, unb64(args.aad), unb64(args.iv), unb64(args.ciphertext))
      try {
        invoke.resolve(JSObject().put("data", b64(plain)))
      } finally {
        plain.fill(0)
      }
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }

  @Command
  fun deleteWrapKey(invoke: Invoke) {
    try {
      KeystoreCrypto.deleteKey(wrapAlias(invoke.parseArgs(PurposeArgs::class.java).purpose))
      invoke.resolve()
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }

  // --- Autofill ---------------------------------------------------------------

  private fun autofill(): AutofillManager? = activity.getSystemService(AutofillManager::class.java)

  /** Whether the phone has autofill and whether HideOS is its service. */
  @Command
  fun autofillStatus(invoke: Invoke) {
    val manager = autofill()
    val supported = manager?.isAutofillSupported == true
    invoke.resolve(
      JSObject()
        .put("supported", supported)
        .put("enabled", supported && manager?.hasEnabledAutofillServices() == true),
    )
  }

  /** Android's "use HideOS for autofill?" screen. */
  @Command
  fun openAutofillSettings(invoke: Invoke) {
    try {
      activity.startActivity(
        Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE)
          .setData(Uri.parse("package:${activity.packageName}")),
      )
      invoke.resolve()
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }

  /** Stops being the autofill service (only the current service may). */
  @Command
  fun disableAutofill(invoke: Invoke) {
    try {
      val manager = autofill()
      if (manager?.hasEnabledAutofillServices() == true) manager.disableAutofillServices()
      invoke.resolve()
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }

  // --- Clipboard --------------------------------------------------------------

  private fun clipboard() = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

  /** Copies with the "sensitive" flag, so Android 13+ hides it from the clipboard preview. */
  @Command
  fun copySensitive(invoke: Invoke) {
    try {
      val args = invoke.parseArgs(CopyArgs::class.java)
      val clip = ClipData.newPlainText(CLIP_LABEL, args.text)
      clip.description.extras = PersistableBundle().apply {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
          putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        } else {
          putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
      }
      val cm = clipboard()
      cm.setPrimaryClip(clip)
      copiedAt = try { cm.primaryClipDescription?.timestamp ?: 0 } catch (_: Exception) { 0 }
      invoke.resolve()
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }

  /**
   * Clears our last copy. In the background Android hides the clipboard from
   * apps, so it can't be checked; it's cleared anyway, since a password left
   * there is worse than clearing something copied after it.
   */
  @Command
  fun clearClipboard(invoke: Invoke) {
    try {
      val cm = clipboard()
      val desc = try { cm.primaryClipDescription } catch (_: Exception) { null }
      val ours = desc == null ||
        (desc.label?.toString() == CLIP_LABEL && (copiedAt == 0L || desc.timestamp == copiedAt))
      if (ours) cm.clearPrimaryClip()
      invoke.resolve(JSObject().put("cleared", ours))
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }

  // --- Device and network ---------------------------------------------------

  @Command
  fun deviceName(invoke: Invoke) {
    val name = try {
      Settings.Global.getString(activity.contentResolver, Settings.Global.DEVICE_NAME)
    } catch (_: Exception) {
      null
    }
    val fallback = listOf(Build.MANUFACTURER, Build.MODEL)
      .filter { !it.isNullOrBlank() }
      .joinToString(" ")
      .ifBlank { "Android phone" }
    invoke.resolve(JSObject().put("name", name?.takeIf { it.isNotBlank() } ?: fallback))
  }

  /** mDNS replies are dropped by Android unless a multicast lock is held. */
  @Command
  fun multicastLock(invoke: Invoke) {
    try {
      val acquire = invoke.parseArgs(MulticastArgs::class.java).acquire
      if (acquire) {
        val lock = multicastLock ?: (activity.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager)
          .createMulticastLock("hideos-sync")
          .apply { setReferenceCounted(false) }
          .also { multicastLock = it }
        lock.acquire()
      } else {
        multicastLock?.takeIf { it.isHeld }?.release()
      }
      invoke.resolve()
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }

  // --- Files from the system picker (content:// URIs) -------------------------

  private fun displayName(uri: Uri): String? =
    activity.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
      if (it.moveToFirst()) it.getString(0) else null
    }

  /** Copies a picked document into a private file, for reading it from Rust. */
  @Command
  fun copyUriToFile(invoke: Invoke) {
    try {
      val args = invoke.parseArgs(UriFileArgs::class.java)
      val uri = Uri.parse(args.uri)
      val input = activity.contentResolver.openInputStream(uri)
        ?: throw Rejection("failed", "Couldn't open the file.")
      input.use { i -> FileOutputStream(File(args.path)).use { o -> i.copyTo(o) } }
      invoke.resolve(JSObject().put("name", displayName(uri) ?: ""))
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }

  /** Writes a private file into a document the user chose to save to. */
  @Command
  fun copyFileToUri(invoke: Invoke) {
    try {
      val args = invoke.parseArgs(UriFileArgs::class.java)
      val uri = Uri.parse(args.uri)
      val output = activity.contentResolver.openOutputStream(uri, "wt")
        ?: throw Rejection("failed", "Couldn't write the file.")
      output.use { o -> FileInputStream(File(args.path)).use { i -> i.copyTo(o) } }
      invoke.resolve(JSObject().put("name", displayName(uri) ?: ""))
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }

  /** Overwrites a document with zeros, then deletes it if the provider allows. */
  @Command
  fun shredUri(invoke: Invoke) {
    try {
      val uri = Uri.parse(invoke.parseArgs(UriArgs::class.java).uri)
      val resolver = activity.contentResolver
      val size = resolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use {
        if (it.moveToFirst() && !it.isNull(0)) it.getLong(0) else 0L
      } ?: 0L
      try {
        resolver.openOutputStream(uri, "w")?.use { o ->
          val zeros = ByteArray(64 * 1024)
          var left = size
          while (left > 0) {
            val n = minOf(left, zeros.size.toLong()).toInt()
            o.write(zeros, 0, n)
            left -= n
          }
        }
      } catch (_: Exception) {
        // Read-only provider: deleting is all that's possible.
      }
      val deleted = try {
        DocumentsContract.deleteDocument(resolver, uri)
      } catch (_: Exception) {
        try { resolver.delete(uri, null, null) > 0 } catch (_: Exception) { false }
      }
      invoke.resolve(JSObject().put("deleted", deleted))
    } catch (e: Exception) {
      reject(invoke, e)
    }
  }
}
