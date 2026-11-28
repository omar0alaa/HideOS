package com.hideos.app.autofill

import android.app.assist.AssistStructure
import android.content.Intent
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.inputmethod.EditorInfo
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.hideos.app.MainActivity
import com.hideos.keystore.KeystoreCrypto
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * What a suggestion opens: unlock (master password, PIN or fingerprint, as
 * set up in the app), then either return the logins for the screen
 * ([Responses.MODE_FILL]), search the vault ([Responses.MODE_PICK]), or
 * confirm a save ([Responses.MODE_SAVE]). Not exported: only Android's
 * autofill (through our PendingIntent) starts it. The screen being filled
 * is read again from the structure Android attaches, never from our extras.
 */
class AutofillActivity : AppCompatActivity() {
  private val worker = Executors.newSingleThreadExecutor()
  private val main = Handler(Looper.getMainLooper())
  private lateinit var mode: String
  private var form: Form<AutofillId>? = null
  private var target: JSONObject? = null
  private var token: String? = null
  /** What Rust calls the screen being filled: `github.com` or the app's name. */
  private var label = ""
  private lateinit var body: LinearLayout
  private var busy = false

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    // Nothing here in screenshots, recordings or the recent-apps preview.
    window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    setResult(RESULT_CANCELED)
    mode = intent.getStringExtra(Responses.EXTRA_MODE) ?: return finish()
    if (mode == Responses.MODE_SAVE) {
      token = intent.getStringExtra(Responses.EXTRA_TOKEN) ?: return finish()
    } else {
      val structure = structureExtra() ?: return finish()
      val parsed = structure.toForm()
      if (parsed.isEmpty()) return finish()
      form = parsed
      target = targetJson(this, structure, parsed)
    }
    body = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      setPadding(dp(24), dp(20), dp(24), dp(16))
    }
    setContentView(body)
    window.setLayout((resources.displayMetrics.widthPixels * 0.92).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
    val args = JSONObject().apply { target?.let { put("target", it) } }
    background({ VaultBridge.call(this, "state", args) }) { state ->
      val s = state.obj()
      if (!s.isNull("label")) label = s.optString("label")
      when {
        !state.isOk -> showMessage("HideOS", state.message)
        !s.optBoolean("exists") -> showNoVault()
        s.optBoolean("unlocked") -> proceed()
        else -> showUnlock(s)
      }
    }
  }

  override fun onDestroy() {
    worker.shutdown()
    super.onDestroy()
  }

  @Suppress("DEPRECATION")
  private fun structureExtra(): AssistStructure? =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
    } else {
      intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE)
    }

  // --- Small UI helpers ----------------------------------------------------------

  private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

  private fun <T> background(work: () -> T, done: (T) -> Unit) {
    busy = true
    worker.execute {
      val result = work()
      main.post {
        busy = false
        if (!isFinishing && !isDestroyed) done(result)
      }
    }
  }

  private fun reset(title: String, subtitle: String?) {
    body.removeAllViews()
    body.addView(TextView(this).apply {
      text = title
      textSize = 20f
      setTypeface(typeface, Typeface.BOLD)
    })
    if (!subtitle.isNullOrEmpty()) {
      body.addView(TextView(this).apply {
        text = subtitle
        setPadding(0, dp(4), 0, dp(12))
      })
    }
  }

  private fun error(): TextView = TextView(this).apply {
    setTextColor(0xFFD32F2F.toInt())
    visibility = View.GONE
    setPadding(0, dp(8), 0, 0)
  }

  private fun TextView.show(message: String) {
    text = message
    visibility = if (message.isEmpty()) View.GONE else View.VISIBLE
  }

  private fun button(label: String, primary: Boolean = true, onClick: () -> Unit): Button =
    Button(this, null, if (primary) 0 else android.R.attr.borderlessButtonStyle).apply {
      text = label
      isAllCaps = false
      setOnClickListener { if (!busy) onClick() }
    }

  private fun row(vararg buttons: Button): LinearLayout = LinearLayout(this).apply {
    orientation = LinearLayout.HORIZONTAL
    gravity = Gravity.END
    setPadding(0, dp(12), 0, 0)
    buttons.forEach { addView(it) }
  }

  private fun field(hintText: String, type: Int): EditText = EditText(this).apply {
    hint = hintText
    inputType = type
    isSingleLine = true
    // Our own fields are never autofilled (by us or anyone else).
    importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
  }

  /**
   * The label Rust returned. Never the app-claimed web domain: Rust ignores
   * it unless the app is a browser it trusts.
   */
  private fun place(): String = label.ifEmpty { "this app" }

  private fun showMessage(title: String, message: String) {
    reset(title, message)
    body.addView(row(button("Close") { finish() }))
  }

  private fun showNoVault() {
    reset("No vault yet", "Open HideOS to create your vault, then come back.")
    body.addView(
      row(
        button("Cancel", primary = false) { finish() },
        button("Open HideOS") {
          startActivity(Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
          finish()
        },
      ),
    )
  }

  // --- Unlocking ---------------------------------------------------------------------

  private fun showUnlock(state: JSONObject) {
    val why = when (mode) {
      Responses.MODE_SAVE -> "to save this login"
      else -> "to fill into ${place()}"
    }
    reset("Unlock HideOS", why)
    val err = error()
    val fingerprint = state.optBoolean("fingerprint") &&
      KeystoreCrypto.biometricAvailability(this) == "ok" &&
      KeystoreCrypto.fingerprintKeyState() == "valid"
    if (state.optBoolean("pin")) {
      val pin = field("6-digit PIN", InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD)
      body.addView(pin)
      val go = { unlock("unlockPin", JSONObject().put("pin", pin.text.toString()), err) { pin.text.clear() } }
      pin.setOnEditorActionListener { _, id, _ -> if (id == EditorInfo.IME_ACTION_DONE || id == EditorInfo.IME_NULL) go(); true }
      pin.addTextChangedListener(object : TextWatcher {
        override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        override fun afterTextChanged(s: Editable?) { if (s?.length == 6 && !busy) go() }
      })
    }
    val password = field("Master password", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
    body.addView(password)
    val unlockPassword = {
      unlock("unlockPassword", JSONObject().put("password", password.text.toString()), err) { password.text.clear() }
    }
    password.setOnEditorActionListener { _, _, _ -> unlockPassword(); true }
    body.addView(err)
    val buttons = mutableListOf(button("Cancel", primary = false) { finish() })
    if (fingerprint) buttons += button("Fingerprint", primary = false) { fingerprint(err) }
    buttons += button("Unlock") { unlockPassword() }
    body.addView(row(*buttons.toTypedArray()))
    if (fingerprint) fingerprint(err)
  }

  private fun unlock(op: String, args: JSONObject, err: TextView, clear: () -> Unit) {
    err.show("")
    background({ VaultBridge.call(this, op, args) }) { reply ->
      clear()
      if (reply.isOk) proceed() else err.show(reply.message.ifEmpty { "That didn't unlock HideOS." })
    }
  }

  private fun fingerprint(err: TextView) {
    err.show("")
    background({ VaultBridge.call(this, "fingerprintIv") }) { reply ->
      if (!reply.isOk) {
        if (reply.dead) KeystoreCrypto.deleteKey(KeystoreCrypto.FINGERPRINT_ALIAS)
        err.show(reply.message)
        return@background
      }
      val cipher = try {
        KeystoreCrypto.fingerprintDecryptCipher(unhex(reply.obj().optString("iv")))
      } catch (e: KeyPermanentlyInvalidatedException) {
        VaultBridge.call(this, "fingerprintOff")
        err.show("A fingerprint was added or removed on this phone, so fingerprint unlock was turned off. Use your master password.")
        return@background
      } catch (e: KeystoreCrypto.MissingKeyException) {
        VaultBridge.call(this, "fingerprintOff")
        err.show("The fingerprint key is missing, so fingerprint unlock was turned off. Use your master password.")
        return@background
      } catch (e: Exception) {
        err.show("Fingerprint unlock isn't available. Use your master password.")
        return@background
      }
      val callback = object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          val unlocked = result.cryptoObject?.cipher ?: return err.show("The fingerprint prompt returned no key.")
          background({ VaultBridge.unlockFingerprint(this@AutofillActivity, unlocked) }) { r ->
            if (r.isOk) {
              proceed()
            } else {
              if (r.dead) KeystoreCrypto.deleteKey(KeystoreCrypto.FINGERPRINT_ALIAS)
              err.show(r.message)
            }
          }
        }

        override fun onAuthenticationError(code: Int, message: CharSequence) {
          if (code != BiometricPrompt.ERROR_NEGATIVE_BUTTON && code != BiometricPrompt.ERROR_USER_CANCELED &&
            code != BiometricPrompt.ERROR_CANCELED
          ) {
            err.show(message.toString())
          }
        }
      }
      val info = BiometricPrompt.PromptInfo.Builder()
        .setTitle("Unlock HideOS")
        .setSubtitle("Touch the sensor to open your vault")
        .setNegativeButtonText("Use master password")
        .setAllowedAuthenticators(androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG)
        .setConfirmationRequired(false)
        .build()
      BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
        .authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
  }

  private fun unhex(s: String): ByteArray = ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }

  // --- After unlocking ---------------------------------------------------------------

  private fun proceed() {
    when (mode) {
      Responses.MODE_FILL -> returnLogins()
      Responses.MODE_PICK -> showPicker()
      Responses.MODE_SAVE -> showSave()
      else -> finish()
    }
  }

  private fun returnLogins() {
    val f = form ?: return finish()
    background({ VaultBridge.call(this, "fill", JSONObject().put("target", target)) }) { reply ->
      if (!reply.isOk) return@background showMessage("HideOS", reply.message)
      val response = Responses.unlocked(this, f, reply.obj().optJSONArray("logins"), Responses.notice(reply.obj()))
      setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response))
      finish()
    }
  }

  // --- Choose a login… -------------------------------------------------------------

  private fun showPicker() {
    reset("Choose a login", "to fill into ${place()}")
    val search = field("Search", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_FILTER)
    body.addView(search)
    val results = mutableListOf<JSONObject>()
    val adapter = object : ArrayAdapter<JSONObject>(this, android.R.layout.simple_list_item_2, android.R.id.text1, results) {
      override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
        val view = super.getView(position, convertView, parent)
        val item = getItem(position)!!
        view.findViewById<TextView>(android.R.id.text1).text = item.optString("title")
        view.findViewById<TextView>(android.R.id.text2).text = item.optString("username")
        return view
      }
    }
    val list = ListView(this).apply {
      this.adapter = adapter
      layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(320))
    }
    val err = error()
    body.addView(list)
    body.addView(err)
    body.addView(row(button("Cancel", primary = false) { finish() }))
    var app = false
    fun refresh(query: String) {
      worker.execute {
        val reply = VaultBridge.call(this, "search", JSONObject().put("target", target).put("query", query))
        main.post {
          if (isFinishing) return@post
          if (!reply.isOk) return@post err.show(reply.message)
          app = reply.obj().optBoolean("app")
          val logins = reply.obj().optJSONArray("logins")
          results.clear()
          for (i in 0 until (logins?.length() ?: 0)) results += logins!!.getJSONObject(i)
          adapter.notifyDataSetChanged()
          err.show(if (results.isEmpty()) "No logins found." else "")
        }
      }
    }
    search.addTextChangedListener(object : TextWatcher {
      override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
      override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
      override fun afterTextChanged(s: Editable?) = refresh(s?.toString() ?: "")
    })
    list.setOnItemClickListener { _, _, position, _ ->
      val login = results[position]
      val title = login.optString("title")
      when {
        login.optBoolean("signatureChanged") -> AlertDialog.Builder(this)
          .setTitle("App signature changed")
          .setMessage("${place()} isn't signed the way it was when $title was linked to it. It may be a different app with the same name, so HideOS won't fill $title here. If you reinstalled it from another store, remove its androidapp:// address from the login in HideOS, then link it again.")
          .setPositiveButton("OK", null)
          .show()
        login.optBoolean("matches") -> pick(login, link = false, err)
        app -> AlertDialog.Builder(this)
          .setTitle("Fill $title in ${place()}?")
          .setMessage("HideOS can remember this, so $title is suggested in ${place()} next time. It adds androidapp://${target?.optString("package")} and the app's signature to the login.")
          .setPositiveButton("Fill and remember") { _, _ -> pick(login, link = true, err) }
          .setNegativeButton("Just this once") { _, _ -> pick(login, link = false, err) }
          .setNeutralButton("Cancel", null)
          .show()
        else -> AlertDialog.Builder(this)
          .setTitle("Use $title on ${place()}?")
          .setMessage("$title isn't saved for ${place()}. Check the address: a page that only looks like the right site can steal your password. Filling adds ${place()} to this login.")
          .setPositiveButton("Add and fill") { _, _ -> pick(login, link = true, err) }
          .setNegativeButton("Cancel", null)
          .show()
      }
    }
    refresh("")
  }

  private fun pick(login: JSONObject, link: Boolean, err: TextView) {
    val f = form ?: return finish()
    val args = JSONObject().put("target", target).put("id", login.optString("id")).put("link", link)
    background({ VaultBridge.call(this, "pick", args) }) { reply ->
      if (!reply.isOk) return@background err.show(reply.message)
      val picked = reply.obj()
      val dataset = Responses.dataset(
        this,
        f,
        picked.optString("title"),
        picked.optString("username"),
        picked.optString("password"),
      ) ?: return@background err.show("There's nothing on this screen to fill.")
      setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset))
      finish()
    }
  }

  // --- Saving --------------------------------------------------------------------

  private fun showSave() {
    val t = token ?: return finish()
    background({ VaultBridge.call(this, "saveInfo", JSONObject().put("token", t)) }) { reply ->
      if (!reply.isOk) return@background showMessage("Couldn't save", reply.message)
      val info = reply.obj()
      val user = info.optString("username")
      val err = error()
      when (info.optString("status")) {
        "same" -> {
          VaultBridge.call(this, "discardSave", JSONObject().put("token", t))
          finish()
        }
        "changed" -> {
          val title = info.optString("title")
          reset("Update password?", "Replace the saved password for $title${if (user.isEmpty()) "" else " ($user)"}. The old one stays in its history.")
          body.addView(err)
          body.addView(
            row(
              button("Not now", primary = false) { discard(t) },
              button("Update") { commit(t, null, err) },
            ),
          )
        }
        else -> {
          reset("Save to HideOS?", "A new login for ${info.optString("target")}${if (user.isEmpty()) "" else " as $user"}.")
          val name = field("Title", InputType.TYPE_CLASS_TEXT).apply { setText(info.optString("suggestedTitle")) }
          body.addView(name)
          body.addView(err)
          body.addView(
            row(
              button("Not now", primary = false) { discard(t) },
              button("Save") { commit(t, name.text.toString(), err) },
            ),
          )
        }
      }
    }
  }

  private fun discard(token: String) {
    VaultBridge.call(this, "discardSave", JSONObject().put("token", token))
    finish()
  }

  private fun commit(token: String, title: String?, err: TextView) {
    val args = JSONObject().put("token", token).put("title", title ?: JSONObject.NULL)
    background({ VaultBridge.call(this, "commitSave", args) }) { reply ->
      if (!reply.isOk) return@background err.show(reply.message)
      Toast.makeText(this, "Saved to HideOS", Toast.LENGTH_SHORT).show()
      setResult(RESULT_OK)
      finish()
    }
  }
}
