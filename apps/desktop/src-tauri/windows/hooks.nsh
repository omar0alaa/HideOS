; Installer hooks (bundle.windows.nsis.installerHooks).

; On a real uninstall (not an update), forget the browser registrations the
; app made at startup: the HKCU keys and the native-messaging manifests.
!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $UpdateMode <> 1
    DeleteRegKey HKCU "Software\Google\Chrome\NativeMessagingHosts\com.hideos.native"
    DeleteRegKey HKCU "Software\Microsoft\Edge\NativeMessagingHosts\com.hideos.native"
    DeleteRegKey HKCU "Software\Chromium\NativeMessagingHosts\com.hideos.native"
    DeleteRegKey HKCU "Software\Mozilla\NativeMessagingHosts\com.hideos.native"
    Delete "$LOCALAPPDATA\HideOS\native-messaging\com.hideos.native.json"
    Delete "$LOCALAPPDATA\HideOS\native-messaging\com.hideos.native.firefox.json"
    RMDir "$LOCALAPPDATA\HideOS\native-messaging"
  ${EndIf}
!macroend
