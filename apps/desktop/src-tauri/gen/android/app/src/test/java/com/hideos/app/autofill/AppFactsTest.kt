package com.hideos.app.autofill

import org.junit.Assert.assertEquals
import org.junit.Test

/** [AppFacts]'s digests, no Android needed. */
class AppFactsTest {
  private val a = "cert a".toByteArray()
  private val b = "cert b".toByteArray()
  private val c = "cert c".toByteArray()

  @Test
  fun sha256IsLowerCaseHex() {
    assertEquals(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
      AppFacts.sha256Hex("abc".toByteArray()),
    )
    assertEquals(64, AppFacts.sha256Hex(byteArrayOf(-1, 0, 127)).length)
  }

  @Test
  fun oneSignerNoRotation() {
    val (now, past) = AppFacts.signerDigests(listOf(a), listOf(a))
    assertEquals(listOf(AppFacts.sha256Hex(a)), now)
    assertEquals(emptyList<String>(), past)
  }

  @Test
  fun rotatedKeysArePast() {
    // History runs oldest first, current last.
    val (now, past) = AppFacts.signerDigests(listOf(c), listOf(a, b, c))
    assertEquals(listOf(AppFacts.sha256Hex(c)), now)
    assertEquals(listOf(AppFacts.sha256Hex(a), AppFacts.sha256Hex(b)), past)
  }

  @Test
  fun severalSignersAndDuplicates() {
    val (now, past) = AppFacts.signerDigests(listOf(a, b, a), emptyList())
    assertEquals(listOf(AppFacts.sha256Hex(a), AppFacts.sha256Hex(b)), now)
    assertEquals(emptyList<String>(), past)
  }

  @Test
  fun nothingKnown() {
    val (now, past) = AppFacts.signerDigests(emptyList(), emptyList())
    assertEquals(emptyList<String>(), now)
    assertEquals(emptyList<String>(), past)
  }
}
