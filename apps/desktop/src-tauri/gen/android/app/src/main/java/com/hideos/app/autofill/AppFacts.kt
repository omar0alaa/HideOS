package com.hideos.app.autofill

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest

/**
 * What Android says about the app being filled, for Rust to decide with
 * (`autofill::Request`): its launcher name, whether it's part of the system,
 * which app installed it, and the SHA-256 of its signing certificates. All
 * of it comes from the package manager, not from the app. Empty when Android
 * won't say (e.g. the package isn't visible to us); Rust then trusts nothing.
 */
data class AppFacts(
  val label: String? = null,
  val systemApp: Boolean = false,
  val installer: String? = null,
  /** Signed with these now. */
  val signers: List<String> = emptyList(),
  /** Signed with these before a key rotation the newer key proved to Android. */
  val pastSigners: List<String> = emptyList(),
) {
  companion object {
    @Suppress("DEPRECATION") // The int-flag forms; the PackageInfoFlags ones need API 33.
    fun read(pm: PackageManager, pkg: String): AppFacts {
      val info = try {
        pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
      } catch (_: PackageManager.NameNotFoundException) {
        return AppFacts()
      }
      val app: ApplicationInfo? = info.applicationInfo
      val signing = info.signingInfo
      val (now, past) = if (signing == null) {
        emptyList<String>() to emptyList()
      } else {
        signerDigests(
          signing.apkContentsSigners.orEmpty().map { it.toByteArray() },
          // Apps with several signers can't rotate: no history.
          if (signing.hasMultipleSigners()) emptyList() else signing.signingCertificateHistory.orEmpty().map { it.toByteArray() },
        )
      }
      return AppFacts(
        label = app?.let { pm.getApplicationLabel(it).toString() },
        systemApp = app != null && (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
        installer = installer(pm, pkg),
        signers = now,
        pastSigners = past,
      )
    }

    /** The installer Android records for [pkg]. */
    @Suppress("DEPRECATION") // getInstallerPackageName: the API 28-29 form.
    private fun installer(pm: PackageManager, pkg: String): String? = try {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        pm.getInstallSourceInfo(pkg).installingPackageName
      } else {
        pm.getInstallerPackageName(pkg)
      }
    } catch (_: Exception) {
      // NameNotFoundException, or IllegalArgumentException below API 30.
      null
    }

    fun sha256Hex(bytes: ByteArray): String =
      MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xff) }

    /**
     * The digests of the [current] signing certificates, and of those in the
     * rotation [history] (oldest first, current last) that aren't current.
     */
    fun signerDigests(current: List<ByteArray>, history: List<ByteArray>): Pair<List<String>, List<String>> {
      val now = current.map(::sha256Hex).distinct()
      val past = history.map(::sha256Hex).filter { it !in now }.distinct()
      return now to past
    }
  }
}
