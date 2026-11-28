package com.hideos.app.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.os.Build
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.service.autofill.SaveInfo
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import com.hideos.app.R
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicInteger

/** Builds what Android shows: one suggestion per login, plus "Choose a login…". */
@Suppress("DEPRECATION") // Dataset.Builder(RemoteViews) and setValue: the API 28-32 forms.
object Responses {
  const val EXTRA_MODE = "com.hideos.app.autofill.MODE"
  const val EXTRA_TOKEN = "com.hideos.app.autofill.TOKEN"
  const val MODE_FILL = "fill"
  const val MODE_PICK = "pick"
  const val MODE_SAVE = "save"

  private val requestCodes = AtomicInteger(1)

  fun presentation(context: Context, title: String, subtitle: String?): RemoteViews =
    RemoteViews(context.packageName, R.layout.autofill_item).apply {
      setTextViewText(R.id.autofill_title, title)
      setTextViewText(R.id.autofill_subtitle, subtitle ?: "")
      setViewVisibility(R.id.autofill_subtitle, if (subtitle.isNullOrEmpty()) android.view.View.GONE else android.view.View.VISIBLE)
    }

  /** Opens [AutofillActivity]. Android adds the screen's structure to the intent. */
  fun intentSender(context: Context, mode: String, token: String? = null): IntentSender {
    val intent = Intent(context, AutofillActivity::class.java)
      .putExtra(EXTRA_MODE, mode)
      .apply { token?.let { putExtra(EXTRA_TOKEN, it) } }
    // Android fills in the extras (the structure), so it must be mutable; the
    // explicit component keeps it from being redirected.
    val flags = PendingIntent.FLAG_CANCEL_CURRENT or
      (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0)
    return PendingIntent.getActivity(context, requestCodes.getAndIncrement(), intent, flags).intentSender
  }

  /** A suggestion that fills [login] (`{id, title, username, password}`) into the form. */
  fun dataset(context: Context, form: Form<AutofillId>, title: String, username: String, password: String): Dataset? {
    val subtitle = username.ifEmpty { null }
    val builder = Dataset.Builder(presentation(context, title, subtitle))
    var any = false
    if (username.isNotEmpty()) {
      for (f in form.usernames) {
        builder.setValue(f.id, AutofillValue.forText(username))
        any = true
      }
    }
    for (f in form.passwords) {
      builder.setValue(f.id, AutofillValue.forText(password))
      any = true
    }
    return if (any) builder.build() else null
  }

  /** "Choose a login…": opens the search; its result is the dataset to fill. */
  fun chooser(context: Context, form: Form<AutofillId>, subtitle: String? = null): Dataset {
    val builder = Dataset.Builder(presentation(context, "Choose a login…", subtitle ?: "Search HideOS"))
    for (id in form.ids) builder.setValue(id, null)
    builder.setAuthentication(intentSender(context, MODE_PICK))
    return builder.build()
  }

  /** Offers to save what's typed into the password field (and username). */
  fun saveInfo(form: Form<AutofillId>): SaveInfo? {
    val passwords = form.passwords.map { it.id }
    if (passwords.isEmpty()) return null
    val type = SaveInfo.SAVE_DATA_TYPE_PASSWORD or
      (if (form.usernames.isEmpty()) 0 else SaveInfo.SAVE_DATA_TYPE_USERNAME)
    val builder = SaveInfo.Builder(type, passwords.toTypedArray())
    val usernames = form.usernames.map { it.id }
    if (usernames.isNotEmpty()) builder.setOptionalIds(usernames.toTypedArray())
    // Web pages often submit without leaving the screen.
    builder.setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
    return builder.build()
  }

  /** Locked: one entry that unlocks first, then shows the logins. */
  fun locked(context: Context, form: Form<AutofillId>): FillResponse {
    val builder = FillResponse.Builder()
      .setAuthentication(
        form.ids.toTypedArray(),
        intentSender(context, MODE_FILL),
        presentation(context, "Unlock HideOS", "to fill your login"),
      )
    saveInfo(form)?.let { builder.setSaveInfo(it) }
    return builder.build()
  }

  /** What the chooser says when a login linked to this app was left out (a `fill` reply). */
  fun notice(fill: JSONObject): String? =
    if (fill.optBoolean("signatureChanged")) "This app's signature changed" else null

  /**
   * The logins from a `fill` reply, or "Choose a login…" when none match or
   * there's a [notice] to show.
   */
  fun unlocked(context: Context, form: Form<AutofillId>, logins: JSONArray?, notice: String? = null): FillResponse {
    val builder = FillResponse.Builder()
    var count = 0
    for (i in 0 until (logins?.length() ?: 0)) {
      val login = logins!!.getJSONObject(i)
      dataset(
        context,
        form,
        login.optString("title"),
        login.optString("username"),
        login.optString("password"),
      )?.let {
        builder.addDataset(it)
        count++
      }
    }
    if (count == 0 || notice != null) builder.addDataset(chooser(context, form, notice))
    saveInfo(form)?.let { builder.setSaveInfo(it) }
    return builder.build()
  }
}
