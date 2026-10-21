package com.hideos.app.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** [FormParser] over plain nodes, no Android needed. */
class FormParserTest {
  private data class Node(
    override val autofillId: String? = null,
    override val children: List<FormNode<String>> = emptyList(),
    override val autofillType: Int = FormParser.AUTOFILL_TYPE_TEXT,
    override val inputType: Int = 0,
    override val autofillHints: List<String> = emptyList(),
    override val htmlTag: String? = null,
    override val htmlAttributes: Map<String, String> = emptyMap(),
    override val idEntry: String? = null,
    override val hint: String? = null,
    override val textValue: String? = null,
    override val importantForAutofill: Int = 0,
    override val isVisible: Boolean = true,
    override val isFocused: Boolean = false,
    override val webDomain: String? = null,
    override val webScheme: String? = null,
  ) : FormNode<String>

  private fun group(vararg children: Node, domain: String? = null, scheme: String? = null, important: Int = 0) =
    Node(autofillType = 0, children = children.toList(), webDomain = domain, webScheme = scheme, importantForAutofill = important)

  private fun input(id: String, type: String, vararg attrs: Pair<String, String>, value: String? = null) =
    Node(id, htmlTag = "input", htmlAttributes = mapOf("type" to type, *attrs), textValue = value)

  // InputType values
  private val text = 0x1
  private val textPassword = 0x81
  private val webPassword = 0xe1
  private val visiblePassword = 0x91
  private val numberPassword = 0x12
  private val email = 0x21

  private fun kinds(form: Form<String>) = form.fields.map { it.id to it.kind }

  @Test
  fun nativeLoginForm() {
    val form = FormParser.parse(
      listOf(
        group(
          Node("title", autofillType = 0),
          Node("user", inputType = text, idEntry = "username_input"),
          Node("pass", inputType = textPassword, textValue = "hunter2"),
          Node("search", inputType = text, hint = "Search"),
        ),
      ),
    )
    assertEquals(listOf("user" to FieldKind.USERNAME, "pass" to FieldKind.PASSWORD), kinds(form))
    assertEquals("hunter2", form.passwords.single().value)
    assertNull(form.webDomain)
  }

  @Test
  fun passwordInputTypes() {
    for (type in listOf(textPassword, webPassword, visiblePassword, numberPassword)) {
      val form = FormParser.parse(listOf(Node("p", inputType = type)))
      assertEquals("input type $type", listOf("p" to FieldKind.PASSWORD), kinds(form))
    }
  }

  @Test
  fun hintsWin() {
    val form = FormParser.parse(
      listOf(
        group(
          Node("u", inputType = text, autofillHints = listOf("emailAddress")),
          Node("p", inputType = text, autofillHints = listOf("password")),
          Node("card", inputType = text, autofillHints = listOf("creditCardNumber")),
          Node("otp", inputType = textPassword, autofillHints = listOf("smsOTPCode")),
          Node("phone", inputType = text, autofillHints = listOf("phone")),
        ),
      ),
    )
    assertEquals(listOf("u" to FieldKind.USERNAME, "p" to FieldKind.PASSWORD), kinds(form))
  }

  @Test
  fun emailInputIsAUsername() {
    val form = FormParser.parse(listOf(Node("e", inputType = email)))
    assertEquals(listOf("e" to FieldKind.USERNAME), kinds(form))
  }

  @Test
  fun plainTextBeforeThePasswordIsTheUsername() {
    val form = FormParser.parse(
      listOf(
        group(
          Node("first", inputType = text),
          Node("second", inputType = text),
          Node("pass", inputType = textPassword),
          Node("after", inputType = text),
        ),
      ),
    )
    assertEquals(listOf("second" to FieldKind.USERNAME, "pass" to FieldKind.PASSWORD), kinds(form))
  }

  @Test
  fun plainTextAloneIsNothing() {
    assertTrue(FormParser.parse(listOf(group(Node("a", inputType = text), Node("b", inputType = text)))).isEmpty())
  }

  @Test
  fun webPageInABrowser() {
    val form = FormParser.parse(
      listOf(
        group(
          group(
            input("u", "text", "name" to "login", value = "omar"),
            input("p", "password", "autocomplete" to "current-password", value = "pw"),
            input("q", "search", "name" to "q"),
            input("h", "hidden", "name" to "csrf"),
            Node("btn", htmlTag = "button"),
            domain = "github.com",
            scheme = "https",
          ),
        ),
      ),
    )
    assertEquals(listOf("u" to FieldKind.USERNAME, "p" to FieldKind.PASSWORD), kinds(form))
    assertEquals("github.com", form.webDomain)
    assertEquals("https", form.webScheme)
    assertEquals("omar", form.usernames.single().value)
  }

  @Test
  fun autocompleteUsernameAndOneTimeCodes() {
    val form = FormParser.parse(
      listOf(
        group(
          input("u", "text", "autocomplete" to "username"),
          input("code", "text", "autocomplete" to "one-time-code"),
          input("cc", "text", "autocomplete" to "cc-number"),
          domain = "example.com",
          scheme = "https",
        ),
      ),
    )
    assertEquals(listOf("u" to FieldKind.USERNAME), kinds(form))
  }

  @Test
  fun onlyFieldsOfThePasswordsPage() {
    // A login iframe from another site inside the page: only the frame with the password counts.
    val form = FormParser.parse(
      listOf(
        group(
          input("news", "email", "name" to "newsletter"),
          group(
            input("u", "email"),
            input("p", "password"),
            domain = "login.example.com",
            scheme = "https",
          ),
          domain = "example.com",
          scheme = "https",
        ),
      ),
    )
    assertEquals(listOf("u" to FieldKind.USERNAME, "p" to FieldKind.PASSWORD), kinds(form))
    assertEquals("login.example.com", form.webDomain)
  }

  @Test
  fun hiddenAndExcludedViewsAreSkipped() {
    val form = FormParser.parse(
      listOf(
        group(
          Node("hidden", inputType = textPassword, isVisible = false),
          Node("no", inputType = textPassword, importantForAutofill = FormParser.IMPORTANT_NO),
          group(Node("inside", inputType = textPassword), important = FormParser.IMPORTANT_NO_EXCLUDE_DESCENDANTS),
          Node("ok", inputType = textPassword),
        ),
      ),
    )
    assertEquals(listOf("ok" to FieldKind.PASSWORD), kinds(form))
  }

  @Test
  fun nonTextViewsAreIgnored() {
    val form = FormParser.parse(listOf(Node("toggle", autofillType = 2, inputType = textPassword)))
    assertTrue(form.isEmpty())
  }
}
