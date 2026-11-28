package com.hideos.app.autofill

import android.app.assist.AssistStructure
import android.content.Context
import android.view.View
import android.view.autofill.AutofillId
import org.json.JSONArray
import org.json.JSONObject

/** [FormNode] over the real view structure Android hands the service. */
class ViewNodeAdapter(private val node: AssistStructure.ViewNode) : FormNode<AutofillId> {
  override val autofillId: AutofillId? get() = node.autofillId
  override val children: List<FormNode<AutofillId>>
    get() = (0 until node.childCount).map { ViewNodeAdapter(node.getChildAt(it)) }
  override val autofillType: Int get() = node.autofillType
  override val inputType: Int get() = node.inputType
  override val autofillHints: List<String> get() = node.autofillHints?.toList().orEmpty()
  override val htmlTag: String? get() = node.htmlInfo?.tag
  override val htmlAttributes: Map<String, String>
    get() = node.htmlInfo?.attributes.orEmpty()
      .mapNotNull { p -> p.first?.let { it.lowercase() to (p.second ?: "") } }
      .toMap()
  override val idEntry: String? get() = node.idEntry
  override val hint: String? get() = node.hint
  override val textValue: String?
    get() = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()
  override val importantForAutofill: Int get() = node.importantForAutofill
  override val isVisible: Boolean get() = node.visibility == View.VISIBLE
  override val isFocused: Boolean get() = node.isFocused
  override val webDomain: String? get() = node.webDomain
  override val webScheme: String? get() = node.webScheme
}

fun AssistStructure.toForm(): Form<AutofillId> =
  FormParser.parse((0 until windowNodeCount).map { ViewNodeAdapter(getWindowNodeAt(it).rootViewNode) })

/** The package of the activity being filled: set by Android, not by that app. */
fun AssistStructure.packageName(): String = activityComponent.packageName

/**
 * What Rust needs to decide which logins belong here (`autofill::Request`).
 * Rust believes the web domain only from known browsers that are part of the
 * system or came from a known store, and fills an app's linked logins only
 * when it's signed with the certificate pinned on them ([AppFacts]).
 */
fun targetJson(context: Context, structure: AssistStructure, form: Form<*>): JSONObject {
  val pkg = structure.packageName()
  val facts = AppFacts.read(context.packageManager, pkg)
  return JSONObject()
    .put("package", pkg)
    .put("webDomain", form.webDomain ?: JSONObject.NULL)
    .put("webScheme", form.webScheme ?: JSONObject.NULL)
    .put("appLabel", facts.label ?: JSONObject.NULL)
    .put("systemApp", facts.systemApp)
    .put("installer", facts.installer ?: JSONObject.NULL)
    .put("signers", JSONArray(facts.signers))
    .put("pastSigners", JSONArray(facts.pastSigners))
}
