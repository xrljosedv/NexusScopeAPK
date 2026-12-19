package com.xrljosedv.nexusscope.ui

import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.xrljosedv.nexusscope.R
import com.xrljosedv.nexusscope.engine.RemoteAssetLoader
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel

class GuideActivity : AppCompatActivity() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private lateinit var llTabs: LinearLayout
    private lateinit var tvBody: TextView
    private var selectedKey = "uso"

    private val sections = listOf(
        "uso" to "Uso Rápido",
        "samsung" to "Samsung",
        "xiaomi" to "Xiaomi/POCO",
        "motorola" to "Motorola/Pixel",
        "oppo" to "OPPO/Realme",
        "huawei" to "Huawei/Honor"
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_guide)

        val ivWall = findViewById<ImageView>(R.id.ivGuideWallpaper)
        RemoteAssetLoader.loadCustomWallpaper(applicationContext, scope, ivWall)

        llTabs = findViewById(R.id.llGuideDeviceTabs)
        tvBody = findViewById(R.id.tvGuideBody)

        val btnBack = findViewById<View>(R.id.btnGuideBack)
        val btnAppInfo = findViewById<View>(R.id.btnGuideOpenAppInfo)
        val btnAccess = findViewById<View>(R.id.btnGuideOpenAccess)
        val btnBattery = findViewById<View>(R.id.btnGuideOpenBattery)

        listOf(btnBack, btnAppInfo, btnAccess, btnBattery).forEach { UiEffects.attachSpringClick(it) }

        btnBack.setOnClickListener { finish() }
        btnAppInfo.setOnClickListener {
            startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
        }
        btnAccess.setOnClickListener {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }
        btnBattery.setOnClickListener {
            try {
                startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")))
            } catch (_: Exception) {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            }
            Toast.makeText(this, "Selecciona 'Sin restricciones' para que Android nunca cierre la VPN", Toast.LENGTH_LONG).show()
        }

        renderTabsAndBody()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun renderTabsAndBody() {
        llTabs.removeAllViews()
        val d = resources.displayMetrics.density
        for ((key, title) in sections) {
            val active = key == selectedKey
            val tv = TextView(this).apply {
                text = title
                textSize = 11.5f
                setTypeface(null, if (active) Typeface.BOLD else Typeface.NORMAL)
                setTextColor(if (active) Color.WHITE else Color.parseColor("#C2D1EE"))
                setBackgroundResource(if (active) R.drawable.bg_chip_active else R.drawable.bg_button_surface)
                setPadding((12 * d).toInt(), (7 * d).toInt(), (12 * d).toInt(), (7 * d).toInt())
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    marginEnd = (6 * d).toInt()
                }
                setOnClickListener { selectedKey = key; renderTabsAndBody() }
            }
            UiEffects.attachSpringClick(tv)
            llTabs.addView(tv)
        }

        tvBody.text = buildGuideContent(selectedKey)
    }

    private fun buildGuideContent(key: String): SpannableStringBuilder {
        val sb = SpannableStringBuilder()
        fun heading(t: String) {
            val s = sb.length
            sb.append("\n══ $t ══\n")
            sb.setSpan(ForegroundColorSpan(Color.parseColor("#4CC2FF")), s, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            sb.setSpan(StyleSpan(Typeface.BOLD), s, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        fun tip(t: String) {
            val s = sb.length
            sb.append("★ $t\n")
            sb.setSpan(ForegroundColorSpan(Color.parseColor("#3EE89A")), s, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            sb.setSpan(StyleSpan(Typeface.BOLD), s, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }

        tip("❄ NexusScope Pro v21 RealClick+HiddenWebs · Aplicación creada por José Elber (@xrljosedv)")

        when (key) {
            "uso" -> {
                heading("1. MODO PRINCIPAL: INSPECTOR DE APKs (Icono NexusScope Pro)")
                sb.append(
                    "• Activa los 3 permisos del inicio: Flotante, Uso y Pantalla (Accesibilidad).\n" +
                        "• Toca 'ACTIVAR MENU FLOTANTE + VPN MITM EN VIVO' y acepta la VPN.\n" +
                        "• Entra directo a cualquier APK (Sticker.ly, TikTok, etc.) SIN elegirla antes: NexusScope detecta en qué app estás, extrae sus APIs, Retrofit, Headers, Cookies, Tokens, Imágenes, Videos, GIFs y Audios en cualquier formato.\n" +
                        "• Cuando cambies a otra APK, la anterior se guarda sola en 'APKS GUARDADOS' del inicio y el panel cambia al instante a la nueva app.\n" +
                        "• En la barra del panel verás 'Apps Reconocidas': solo muestra las apps con tráfico real para que nunca te estorben apps de fondo.\n\n"
                )
                heading("2. INSPECTOR WEBS INTEGRADO (Sin doble icono)")
                sb.append(
                    "• Toca el botón 'WEBS (PLAYWRIGHT)' dentro de NexusScope Pro (o en el menú flotante).\n" +
                        "• Ábrelo para buscar cualquier tema o pegar cualquier URL de página web.\n" +
                        "• Incluye Auto-Scroll, cambio de User-Agent (Móvil/PC), consola Eval JS estilo Playwright, captura total de Fetch/XHR/WebSocket, Cookies HttpOnly, localStorage, todos los formatos de imágenes/videos/GIF/SVG/audio y exportación a JSON completo.\n\n"
                )
                heading("3. SIN CRASHES NI CIERRES + LIMPIEZA DE CACHE")
                sb.append(
                    "• v12 Navidad integra motor anti-spam, limpieza automática y botón manual 'Caché' para liberar memoria y evitar cierres.\n" +
                        "• Al desplazarte, buscar o dar clic en botones dentro de un APK, captura al instante SOLO esa aplicación.\n" +
                        "• Toca el botón dorado 'Sin Ahorro' abajo para evitar que Android cierre la VPN en segundo plano.\n"
                )
            }
            "samsung" -> {
                heading("SAMSUNG GALAXY (One UI 5 / 6 / 7 / 8 / 9)")
                sb.append(
                    "1) PERMITIR DETECTOR DE PANTALLA (Si sale 'A la app se le negó el acceso'):\n" +
                        "   • Toca abajo el botón 'Info App (⋮)' (Ajustes → Aplicaciones → NexusScope Pro).\n" +
                        "   • Toca los 3 puntos (⋮) arriba a la derecha → 'Permitir ajustes restringidos' → pon tu PIN/huella.\n" +
                        "   • Luego toca 'Accesibilidad' → 'Aplicaciones instaladas' → activa 'NexusScope Pro (Detector Pantalla/APK)'.\n\n" +
                        "2) INSTALAR CERTIFICADO CA PARA HTTPS EN VIVO:\n" +
                        "   • En NexusScope toca 'INSTALAR CERT CA (HTTPS)' (guarda Downloads/NexusScope/NexusScopeCA.crt).\n" +
                        "   • Ve a Ajustes → Seguridad y privacidad → Más ajustes de seguridad → Instalar desde almacenamiento → Certificado de CA → elige NexusScopeCA.crt.\n\n" +
                        "3) EVITAR QUE SAMSUNG CIERRE LA VPN:\n" +
                        "   • Info App → Batería → selecciona 'Sin restricciones'.\n"
                )
            }
            "xiaomi" -> {
                heading("XIAOMI / REDMI / POCO (MIUI / HyperOS)")
                sb.append(
                    "1) DESBLOQUEAR ACCESIBILIDAD:\n" +
                        "   • Toca 'Info App (⋮)' → baja hasta 'Permitir configuración restringida' (o en los 3 puntos arriba) y actívalo.\n" +
                        "   • Toca 'Accesibilidad' → 'Apps descargadas' → activa 'NexusScope Pro' y espera el contador de 10s para aceptar.\n\n" +
                        "2) VENTANA FLOTANTE Y SEGUNDO PLANO EN HYPEROS:\n" +
                        "   • Info App → Otros permisos → activa 'Mostrar ventanas emergentes mientras se ejecuta en segundo plano'.\n" +
                        "   • Info App → Inicio automático → Activar.\n" +
                        "   • Info App → Ahorro de batería → Sin restricciones.\n\n" +
                        "3) CERTIFICADO CA:\n" +
                        "   • Ajustes → Huellas, datos faciales y bloqueo → Privacidad → Cifrado y credenciales → Instalar un certificado → Certificado de CA → NexusScopeCA.crt.\n"
                )
            }
            "motorola" -> {
                heading("MOTOROLA / GOOGLE PIXEL / ANDROID PURO")
                sb.append(
                    "1) ACTIVAR DETECTOR DE PANTALLA:\n" +
                        "   • Primero intenta encender NexusScope en Accesibilidad (eso desbloquea el menú oculto).\n" +
                        "   • Toca 'Info App (⋮)' → 3 puntos arriba derecha → 'Permitir configuración restringida'.\n" +
                        "   • Vuelve a 'Accesibilidad' → 'NexusScope Pro (Detector Pantalla/APK)' → Activar.\n\n" +
                        "2) CERTIFICADO CA HTTPS:\n" +
                        "   • Ajustes → Seguridad y privacidad → Más seguridad y privacidad → Cifrado y credenciales → Instalar certificado → Certificado de CA → Downloads/NexusScope/NexusScopeCA.crt.\n\n" +
                        "3) BATERÍA:\n" +
                        "   • Info App → Uso de batería de la app → Sin restricciones.\n"
                )
            }
            "oppo" -> {
                heading("OPPO / REALME / ONEPLUS (ColorOS / OxygenOS)")
                sb.append(
                    "1) ACTIVAR ACCESIBILIDAD:\n" +
                        "   • Toca 'Info App (⋮)' → 3 puntos arriba derecha → 'Permitir ajustes restringidos'.\n" +
                        "   • Entra a Ajustes → Ajustes adicionales → Accesibilidad → Apps descargadas → activa NexusScope Pro.\n\n" +
                        "2) PERMISOS DE SEGUNDO PLANO:\n" +
                        "   • Info App → Uso de la batería → activa 'Permitir actividad en primer plano' y 'Permitir actividad en segundo plano'.\n\n" +
                        "3) CERTIFICADO CA:\n" +
                        "   • Ajustes → Contraseña y seguridad → Seguridad del sistema → Almacenamiento de credenciales → Instalar desde almacenamiento → Certificado de CA → NexusScopeCA.crt.\n"
                )
            }
            "huawei" -> {
                heading("HUAWEI / HONOR (EMUI / MagicOS)")
                sb.append(
                    "1) ACTIVAR ACCESIBILIDAD:\n" +
                        "   • Ajustes → Funciones de accesibilidad → Accesibilidad → Servicios instalados → NexusScope Pro → Activar.\n" +
                        "   • Si aparece bloqueado, ve a Info App → 3 puntos → Permitir ajustes restringidos.\n\n" +
                        "2) EVITAR CIERRE DE LA VPN:\n" +
                        "   • Ajustes → Batería → Inicio de aplicaciones → busca NexusScope Pro → desactiva 'Gestionar automáticamente' y deja activos los 3 interruptores (Inicio automático, Inicio secundario, Ejecutar en segundo plano).\n\n" +
                        "3) CERTIFICADO CA:\n" +
                        "   • Ajustes → Seguridad → Más ajustes → Cifrado y credenciales → Instalar desde almacenamiento → Certificado de CA → NexusScopeCA.crt.\n"
                )
            }
        }
        return sb
    }
}
