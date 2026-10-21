package com.hideos.app.autofill

/**
 * What the parser reads from one view of the screen being filled. On the
 * phone [ViewNodeAdapter] wraps `AssistStructure.ViewNode`; tests use plain
 * objects. Nothing here touches Android classes, so it runs under plain JUnit.
 */
interface FormNode<Id> {
  val autofillId: Id?
  val children: List<FormNode<Id>>
  /** `View.AUTOFILL_TYPE_*`. */
  val autofillType: Int
  /** `InputType` bits. */
  val inputType: Int
  val autofillHints: List<String>
  /** For web content: the HTML tag and attributes (names lower-cased). */
  val htmlTag: String?
  val htmlAttributes: Map<String, String>
  val idEntry: String?
  val hint: String?
  /** The text the user typed (save requests). */
  val textValue: String?
  /** `View.IMPORTANT_FOR_AUTOFILL_*`. */
  val importantForAutofill: Int
  val isVisible: Boolean
  val isFocused: Boolean
  /** Set by browsers (and web views) on the node that holds a page. */
  val webDomain: String?
  val webScheme: String?
}

enum class FieldKind { USERNAME, PASSWORD }

data class Field<Id>(
  val id: Id,
  val kind: FieldKind,
  val value: String?,
  val focused: Boolean,
  val webDomain: String?,
  val webScheme: String?,
)

/** The username and password fields on a screen, all from one page. */
data class Form<Id>(val webDomain: String?, val webScheme: String?, val fields: List<Field<Id>>) {
  val usernames: List<Field<Id>> get() = fields.filter { it.kind == FieldKind.USERNAME }
  val passwords: List<Field<Id>> get() = fields.filter { it.kind == FieldKind.PASSWORD }
  val ids: List<Id> get() = fields.map { it.id }
  fun isEmpty() = fields.isEmpty()
}

/**
 * Finds username and password fields; everything else (search boxes, card
 * numbers, one-time codes, addresses) is ignored. Password fields are known
 * by their input type, autofill hints or `<input type=password>`; username
 * fields by hints, `autocomplete`, e-mail input types or their id/name, or,
 * failing all that, as the text field just before the first password.
 */
object FormParser {
  // android.view.View
  const val AUTOFILL_TYPE_TEXT = 1
  const val IMPORTANT_NO = 0x2
  const val IMPORTANT_YES_EXCLUDE_DESCENDANTS = 0x4
  const val IMPORTANT_NO_EXCLUDE_DESCENDANTS = 0x8

  // android.text.InputType
  private const val CLASS_MASK = 0x0000000f
  private const val VARIATION_MASK = 0x00000ff0
  private const val CLASS_TEXT = 0x1
  private const val CLASS_NUMBER = 0x2
  private const val TEXT_EMAIL = 0x20
  private const val TEXT_PASSWORD = 0x80
  private const val TEXT_VISIBLE_PASSWORD = 0x90
  private const val TEXT_WEB_EMAIL = 0xd0
  private const val TEXT_WEB_PASSWORD = 0xe0
  private const val TEXT_FILTER = 0xb0
  private const val NUMBER_PASSWORD = 0x10

  private val PASSWORD_HINTS = setOf("password", "current-password", "new-password")
  private val USERNAME_HINTS = setOf("username", "emailaddress", "email", "new-username")
  private val USERNAME_WORDS = listOf("user", "login", "email", "e-mail", "mail", "account", "identifier", "signin")
  private val NOT_LOGIN_WORDS = listOf("search", "captcha", "otp", "one-time", "code", "card", "cvc", "cvv", "promo", "coupon")

  private enum class Guess { PASSWORD, USERNAME, MAYBE_USERNAME }

  private data class Seen<Id>(val node: FormNode<Id>, val id: Id, val guess: Guess, val domain: String?, val scheme: String?)

  fun <Id> parse(roots: List<FormNode<Id>>): Form<Id> {
    val seen = mutableListOf<Seen<Id>>()
    for (root in roots) walk(root, null, null, seen)
    // One page only: the one holding the first password field (else the first field).
    val anchor = seen.firstOrNull { it.guess == Guess.PASSWORD } ?: seen.firstOrNull { it.guess == Guess.USERNAME }
      ?: return Form(null, null, emptyList())
    val page = seen.filter { it.domain == anchor.domain && it.scheme == anchor.scheme }
    val fields = mutableListOf<Field<Id>>()
    val firstPassword = page.indexOfFirst { it.guess == Guess.PASSWORD }
    val hasUsername = page.any { it.guess == Guess.USERNAME }
    // A plain text field right before the password is the username.
    val implied = if (!hasUsername && firstPassword > 0) {
      page.subList(0, firstPassword).lastOrNull { it.guess == Guess.MAYBE_USERNAME }
    } else null
    for (s in page) {
      val kind = when {
        s.guess == Guess.PASSWORD -> FieldKind.PASSWORD
        s.guess == Guess.USERNAME || s === implied -> FieldKind.USERNAME
        else -> null
      } ?: continue
      fields += Field(s.id, kind, s.node.textValue, s.node.isFocused, s.domain, s.scheme)
    }
    return Form(anchor.domain, anchor.scheme, fields)
  }

  private fun <Id> walk(node: FormNode<Id>, domain: String?, scheme: String?, out: MutableList<Seen<Id>>) {
    if (!node.isVisible) return
    val important = node.importantForAutofill
    if (important and IMPORTANT_NO_EXCLUDE_DESCENDANTS != 0) return
    val here = node.webDomain?.takeIf { it.isNotBlank() }
    val d = here ?: domain
    val s = if (here != null) node.webScheme else scheme
    val id = node.autofillId
    if (id != null && important and IMPORTANT_NO == 0) {
      guess(node)?.let { out += Seen(node, id, it, d, s) }
    }
    if (important and IMPORTANT_YES_EXCLUDE_DESCENDANTS != 0) return
    for (child in node.children) walk(child, d, s, out)
  }

  private fun words(node: FormNode<*>): String =
    listOfNotNull(
      node.idEntry,
      node.hint,
      node.htmlAttributes["name"],
      node.htmlAttributes["id"],
      node.htmlAttributes["placeholder"],
      node.htmlAttributes["aria-label"],
    ).joinToString(" ").lowercase()

  private fun guess(node: FormNode<*>): Guess? {
    if (node.autofillType != AUTOFILL_TYPE_TEXT) return null
    val html = node.htmlTag?.lowercase()
    if (html != null && html != "input") return null
    val type = node.htmlAttributes["type"]?.lowercase()
    if (type != null && type !in setOf("text", "email", "password", "tel")) return null
    val autocomplete = node.htmlAttributes["autocomplete"]?.lowercase()?.split(' ').orEmpty()
    val hints = node.autofillHints.map { it.lowercase() } + autocomplete
    val cls = node.inputType and CLASS_MASK
    val variation = node.inputType and VARIATION_MASK

    val passwordType = (cls == CLASS_TEXT && variation in setOf(TEXT_PASSWORD, TEXT_WEB_PASSWORD, TEXT_VISIBLE_PASSWORD)) ||
      (cls == CLASS_NUMBER && variation == NUMBER_PASSWORD) || type == "password"
    if (hints.any { it in PASSWORD_HINTS } || passwordType) {
      // A one-time code in a password-type box is still not the password.
      return if (hints.any { it.contains("otp") || it == "one-time-code" }) null else Guess.PASSWORD
    }
    if (hints.any { it in USERNAME_HINTS }) return Guess.USERNAME
    // Explicit hints for something else (card, address, phone, name, OTP…).
    if (node.autofillHints.isNotEmpty() || autocomplete.any { it.isNotBlank() && it != "on" && it != "off" }) return null
    if (cls == CLASS_TEXT && variation == TEXT_FILTER) return null
    val w = words(node)
    if (NOT_LOGIN_WORDS.any { w.contains(it) }) return null
    if ((cls == CLASS_TEXT && (variation == TEXT_EMAIL || variation == TEXT_WEB_EMAIL)) || type == "email") {
      return Guess.USERNAME
    }
    if (USERNAME_WORDS.any { w.contains(it) }) return Guess.USERNAME
    return if (cls == CLASS_TEXT || type == "text" || type == "tel" || (html == "input" && type == null)) {
      Guess.MAYBE_USERNAME
    } else null
  }
}
