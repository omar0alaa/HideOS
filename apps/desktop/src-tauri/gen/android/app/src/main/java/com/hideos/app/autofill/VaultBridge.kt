package com.hideos.app.autofill

import android.content.Context
import org.json.JSONObject
import javax.crypto.Cipher

/**
 * The autofill side's door into the app's Rust library (`src/autofill/android.rs`).
 * It works on the same process-wide vault session as the app's own
 * commands, so it needs nothing from Tauri, which may not be running.
 *
 * Requests and replies are JSON. Passwords only come back in `fill` and
 * `pick` replies; the vault key never crosses: a master password or PIN goes
 * in, and for the fingerprint the prompt's unlocked [Cipher] is passed in
 * and the decryption runs through it from Rust.
 */
object VaultBridge {
  @Volatile private var ready = false

  @JvmStatic private external fun nativeInit(dataDir: String): String
  @JvmStatic private external fun nativeCall(request: String): String
  @JvmStatic private external fun nativeUnlockFingerprint(cipher: Cipher): String

  /** A reply: [ok] on success, else [kind] ("locked", "invalid", "failed", …) and [message]. */
  class Reply(json: String) {
    private val root = JSONObject(json)
    val ok: Any? = if (root.has("ok")) root.opt("ok") else null
    val isOk = root.has("ok")
    private val error = root.optJSONObject("error")
    val kind: String = error?.optString("kind", "failed") ?: ""
    val message: String = error?.optString("message", "") ?: ""
    /** The quick-unlock wrap can never work again (already removed in Rust). */
    val dead = root.optBoolean("dead", false)
    val isLocked get() = !isOk && kind == "locked"
    fun obj(): JSONObject = ok as? JSONObject ?: JSONObject()
  }

  @Synchronized
  fun init(context: Context) {
    if (ready) return
    System.loadLibrary("hideos_desktop_lib")
    nativeInit(context.applicationContext.dataDir.absolutePath)
    ready = true
  }

  fun call(context: Context, op: String, args: JSONObject = JSONObject()): Reply {
    init(context)
    return Reply(nativeCall(args.put("op", op).toString()))
  }

  fun unlockFingerprint(context: Context, cipher: Cipher): Reply {
    init(context)
    return Reply(nativeUnlockFingerprint(cipher))
  }
}
