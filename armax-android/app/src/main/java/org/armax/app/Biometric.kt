package org.armax.app

import android.content.Context
import android.content.ContextWrapper
import android.os.Build
import android.os.SystemClock
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

/** Huella, rostro o PIN/patrón/contraseña del teléfono (lo que el usuario tenga configurado). */
private val AUTHENTICATORS =
    BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL

/** La actividad que hospeda el contenido de Compose, aunque el contexto venga envuelto. */
fun Context.findActivity(): FragmentActivity? {
    var c: Context? = this
    while (c is ContextWrapper) {
        if (c is FragmentActivity) return c
        c = c.baseContext
    }
    return null
}

object Biometric {
    /**
     * ¿Puede el teléfono verificar al usuario? Hace falta Android 9 o superior (el diálogo del
     * sistema) y un bloqueo de pantalla o una huella configurados. Si no, las funciones de
     * seguridad quedan desactivadas y la app se comporta como antes.
     */
    fun available(ctx: Context): Boolean =
        Build.VERSION.SDK_INT >= 28 &&
            BiometricManager.from(ctx).canAuthenticate(AUTHENTICATORS) == BiometricManager.BIOMETRIC_SUCCESS

    /**
     * Muestra el diálogo del sistema. `onFailure` recibe el texto del error, o "" si el usuario
     * simplemente canceló.
     */
    fun authenticate(
        activity: FragmentActivity,
        title: String,
        subtitle: String?,
        onSuccess: () -> Unit,
        onFailure: (String) -> Unit,
    ) {
        try {
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onSuccess()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    val cancelled = errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                        errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
                        errorCode == BiometricPrompt.ERROR_CANCELED
                    onFailure(if (cancelled) "" else errString.toString())
                }
            }
            val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
            val builder = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setAllowedAuthenticators(AUTHENTICATORS)
            if (subtitle != null) builder.setSubtitle(subtitle)
            prompt.authenticate(builder.build())
        } catch (e: Exception) {
            onFailure(e.message ?: e.toString())
        }
    }
}

/** Preferencias de seguridad: surten efecto al instante (no pasan por "Guardar" ni reinician el nodo). */
object SecurityPrefs {
    private fun p(ctx: Context) = ctx.applicationContext.getSharedPreferences("armax_security", Context.MODE_PRIVATE)

    fun lockEnabled(ctx: Context): Boolean = p(ctx).getBoolean("lock", false)
    fun setLock(ctx: Context, v: Boolean) = p(ctx).edit().putBoolean("lock", v).apply()

    /** Por defecto se pide al enviar (solo actúa si el teléfono tiene huella o bloqueo de pantalla). */
    fun confirmSend(ctx: Context): Boolean = p(ctx).getBoolean("confirm_send", true)
    fun setConfirmSend(ctx: Context, v: Boolean) = p(ctx).edit().putBoolean("confirm_send", v).apply()
}

/**
 * Bloqueo de la app. Solo bloquea la pantalla: el nodo y el minero siguen en segundo plano.
 * Se bloquea al abrir la app y al volver tras más de 30 s fuera.
 */
object AppLock {
    private const val GRACE_MS = 30_000L

    var locked by mutableStateOf(false)
        private set
    private var stoppedAt = 0L
    private var seen = false

    fun onForeground(ctx: Context) {
        val first = !seen
        seen = true
        if (!SecurityPrefs.lockEnabled(ctx) || !Biometric.available(ctx)) {
            locked = false
            return
        }
        if (first || SystemClock.elapsedRealtime() - stoppedAt > GRACE_MS) locked = true
    }

    fun onBackground() {
        stoppedAt = SystemClock.elapsedRealtime()
    }

    fun unlock() {
        locked = false
    }
}
