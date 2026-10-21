# Tauri finds @TauriPlugin classes, @Command methods and @InvokeArg fields by
# reflection; the app's Tauri rules keep those.
#
# The app's Rust code calls KeystoreCrypto.unwrap over JNI (Android autofill,
# which runs without Tauri), so its class and method names must survive R8.
-keep class com.hideos.keystore.KeystoreCrypto {
    public static byte[] unwrap(java.lang.String, byte[], byte[], byte[]);
}
