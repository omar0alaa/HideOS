package com.hideos.app.autofill

import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.util.Log
import org.json.JSONObject

/**
 * HideOS as Android's autofill service. Suggestions only fill when the user
 * taps one; nothing is filled on its own. Which logins belong to a screen is
 * decided in Rust (`src/autofill.rs`), on the same vault session the app uses.
 * A locked vault gets one "Unlock HideOS" entry that opens [AutofillActivity].
 */
class HideAutofillService : AutofillService() {
  override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
    try {
      val structure = request.fillContexts.last().structure
      if (structure.packageName() == packageName) return callback.onSuccess(null)
      val form = structure.toForm()
      if (form.isEmpty()) return callback.onSuccess(null)
      val reply = VaultBridge.call(this, "fill", JSONObject().put("target", targetJson(this, structure, form)))
      when {
        reply.isLocked -> callback.onSuccess(Responses.locked(this, form))
        reply.isOk -> callback.onSuccess(
          Responses.unlocked(this, form, reply.obj().optJSONArray("logins"), Responses.notice(reply.obj())),
        )
        // Not a page or app HideOS fills (e.g. an ftp page).
        else -> callback.onSuccess(null)
      }
    } catch (e: Exception) {
      Log.w(TAG, "fill request failed: ${e.javaClass.simpleName}")
      callback.onSuccess(null)
    }
  }

  override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
    try {
      val contexts = request.fillContexts
      val structure = contexts.last().structure
      if (structure.packageName() == packageName) return callback.onSuccess()
      // Sign-in can span screens (username first, then password).
      val forms = contexts.map { it.structure.toForm() }
      val form = forms.last()
      val password = forms.asReversed().firstNotNullOfOrNull { f ->
        f.passwords.firstOrNull { !it.value.isNullOrEmpty() }?.value
      } ?: return callback.onSuccess()
      val username = forms.asReversed().firstNotNullOfOrNull { f ->
        f.usernames.firstOrNull { !it.value.isNullOrBlank() }?.value
      } ?: ""
      val staged = VaultBridge.call(
        this,
        "stageSave",
        JSONObject()
          .put("target", targetJson(this, structure, form))
          .put("username", username)
          .put("password", password),
      )
      if (!staged.isOk) return callback.onFailure(staged.message.ifEmpty { "HideOS can't save this login." })
      val token = staged.obj().optString("token")
      // Already saved exactly so: nothing to ask.
      val info = VaultBridge.call(this, "saveInfo", JSONObject().put("token", token))
      if (info.isOk && info.obj().optString("status") == "same") {
        VaultBridge.call(this, "discardSave", JSONObject().put("token", token))
        return callback.onSuccess()
      }
      // Unlock (if needed) and confirm in HideOS.
      callback.onSuccess(Responses.intentSender(this, Responses.MODE_SAVE, token))
    } catch (e: Exception) {
      Log.w(TAG, "save request failed: ${e.javaClass.simpleName}")
      callback.onFailure("HideOS couldn't save this login.")
    }
  }

  private companion object {
    const val TAG = "HideOSAutofill"
  }
}
