package com.xrljosedv.nexusscope.ui

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.text.style.UnderlineSpan
import android.view.KeyEvent
import android.view.View
import android.view.inputmethod.EditorInfo
import android.webkit.CookieManager
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.xrljosedv.nexusscope.R
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.engine.PatternEngine
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.MediaAssetItem
import com.xrljosedv.nexusscope.model.StorageItem
import org.json.JSONArray
import org.json.JSONObject

class WebMailScopeActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var etUrl: EditText
    private lateinit var tvStatus: TextView
    private lateinit var sessionDrawer: View
    private lateinit var tvDrawerBody: TextView

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_webmail_scope)

        webView = findViewById(R.id.webViewScope)
        etUrl = findViewById(R.id.etWebUrl)
        tvStatus = findViewById(R.id.tvWebSessionStatus)
        sessionDrawer = findViewById(R.id.sessionDrawerContainer)
        tvDrawerBody = findViewById(R.id.tvSessionDrawerBody)

        val cookieManager = CookieManager.getInstance()
        cookieManager.setAcceptCookie(true)
        cookieManager.setAcceptThirdPartyCookies(webView, true)

        val defaultUa = WebSettings.getDefaultUserAgent(this)
        val cleanUa = defaultUa.replace("; wv", "").replace(Regex("""Version/\d+\.\d+\s+"""), "")

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            databaseEnabled = true
            loadsImagesAutomatically = true
            mixedContentMode = WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE
            userAgentString = cleanUa
            builtInZoomControls = true
            displayZoomControls = false
            setSupportMultipleWindows(false)
        }

        webView.addJavascriptInterface(NexusJsBridge(), "NexusAndroidBridge")
        webView.webChromeClient = WebChromeClient()
        webView.webViewClient = object : WebViewClient() {
            override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                super.onPageStarted(view, url, favicon)
                if (!url.isNullOrBlank()) {
                    etUrl.setText(url)
                    captureNativeCookiesForUrl(url)
                }
            }

            override fun onPageFinished(view: WebView?, url: String?) {
                super.onPageFinished(view, url)
                if (!url.isNullOrBlank()) {
                    etUrl.setText(url)
                    captureNativeCookiesForUrl(url)
                    injectNexusHookScript(view)
                }
            }

            override fun shouldInterceptRequest(view: WebView?, request: WebResourceRequest?): WebResourceResponse? {
                if (request != null) {
                    val reqUrl = request.url?.toString().orEmpty()
                    if (reqUrl.startsWith("http://", true) || reqUrl.startsWith("https://", true)) {
                        val method = request.method ?: "GET"
                        val headers = request.requestHeaders ?: emptyMap()
                        val host = PatternEngine.extractHost(reqUrl)
                        val label = labelForHost(host)
                        ScopeRepository.addEntry(
                            CaptureEntry(0L, "webmail.$host", label, "web-nav", method, reqUrl, host = host, sourceFile = "Mail/Web", reqHeaders = headers),
                            deduplicate = true
                        )
                    }
                }
                return super.shouldInterceptRequest(view, request)
            }
        }

        val btnBack = findViewById<View>(R.id.btnWebBack)
        val btnGo = findViewById<View>(R.id.btnWebGo)
        val btnDump = findViewById<View>(R.id.btnDumpSessionNow)
        val btnViewSession = findViewById<View>(R.id.btnViewCapturedSession)
        val btnCopySession = findViewById<View>(R.id.btnCopySessionDump)
        val btnCloseDrawer = findViewById<View>(R.id.btnCloseSessionDrawer)

        listOf(btnBack, btnGo, btnDump, btnViewSession, btnCopySession, btnCloseDrawer).forEach {
            UiEffects.attachSpringClick(it)
        }

        btnBack.setOnClickListener { finish() }
        btnGo.setOnClickListener { loadTypedUrl() }
        etUrl.setOnEditorActionListener { _, actionId, event ->
            if (actionId == EditorInfo.IME_ACTION_GO || (event != null && event.keyCode == KeyEvent.KEYCODE_ENTER)) {
                loadTypedUrl(); true
            } else false
        }

        findViewById<View>(R.id.btnPresetGmail).setOnClickListener { navigate("https://mail.google.com/mail/u/0/") }
        findViewById<View>(R.id.btnPresetGoogle).setOnClickListener { navigate("https://myaccount.google.com/") }
        findViewById<View>(R.id.btnPresetOutlook).setOnClickListener { navigate("https://outlook.live.com/mail/0/") }
        findViewById<View>(R.id.btnPresetYahoo).setOnClickListener { navigate("https://mail.yahoo.com/") }
        findViewById<View>(R.id.btnPresetProton).setOnClickListener { navigate("https://mail.proton.me/") }
        btnDump.setOnClickListener { dumpFullCurrentSession() }
        btnViewSession.setOnClickListener { openSessionSummaryDrawer() }
        btnCloseDrawer.setOnClickListener { sessionDrawer.visibility = View.GONE }
        btnCopySession.setOnClickListener {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("NexusScope Session", tvDrawerBody.text.toString()))
            Toast.makeText(this, "Sesión completa copiada", Toast.LENGTH_SHORT).show()
        }

        val initial = intent?.getStringExtra(EXTRA_URL) ?: "https://mail.google.com/mail/u/0/"
        navigate(initial)
    }

    override fun onDestroy() {
        try { webView.removeJavascriptInterface("NexusAndroidBridge"); webView.destroy() } catch (_: Exception) {}
        super.onDestroy()
    }

    private fun loadTypedUrl() {
        var raw = etUrl.text?.toString()?.trim().orEmpty()
        if (raw.isBlank()) return
        if (!raw.startsWith("http://", true) && !raw.startsWith("https://", true)) raw = "https://$raw"
        navigate(raw)
    }

    private fun navigate(url: String) {
        etUrl.setText(url)
        webView.loadUrl(url)
    }

    private fun labelForHost(host: String): String {
        val h = host.lowercase()
        return when {
            h.contains("google.com") || h.contains("gmail") -> "Correo Gmail"
            h.contains("live.com") || h.contains("outlook") || h.contains("microsoft") -> "Correo Outlook"
            h.contains("yahoo") -> "Correo Yahoo"
            h.contains("proton") -> "Correo Proton"
            h.isNotBlank() -> host
            else -> "Mail/Web"
        }
    }

    private fun captureNativeCookiesForUrl(url: String) {
        try {
            val cm = CookieManager.getInstance()
            val host = PatternEngine.extractHost(url)
            val label = labelForHost(host)
            val targets = LinkedHashSet<String>()
            targets.add(url)
            if (host.contains("google.com", true)) {
                targets.addAll(listOf("https://mail.google.com", "https://accounts.google.com", "https://myaccount.google.com", "https://google.com"))
            } else if (host.contains("live.com", true) || host.contains("outlook", true) || host.contains("microsoft", true)) {
                targets.addAll(listOf("https://outlook.live.com", "https://login.live.com", "https://login.microsoftonline.com"))
            } else if (host.contains("yahoo.com", true)) {
                targets.addAll(listOf("https://mail.yahoo.com", "https://login.yahoo.com"))
            } else if (host.contains("proton.me", true)) {
                targets.addAll(listOf("https://mail.proton.me", "https://account.proton.me"))
            }
            for (t in targets) {
                val raw = cm.getCookie(t)
                if (!raw.isNullOrBlank()) {
                    ScopeRepository.parseCookieString(raw, PatternEngine.extractHost(t).ifBlank { host }, label, isHttpOnly = true)
                }
            }
            updateLiveStatusBanner(label)
        } catch (_: Exception) {}
    }

    private fun updateLiveStatusBanner(label: String) {
        val tokens = ScopeRepository.collectAllTokens().size
        val cookies = ScopeRepository.cookies.value.size
        val ids = ScopeRepository.sessionIds.value.size
        val media = ScopeRepository.media.value.size
        runOnUiThread { tvStatus.text = "$label · $cookies cookies · $tokens tokens · $ids IDs · $media media" }
    }

    private fun dumpFullCurrentSession() {
        val currentUrl = webView.url ?: etUrl.text?.toString().orEmpty()
        if (currentUrl.isNotBlank()) captureNativeCookiesForUrl(currentUrl)
        injectNexusHookScript(webView)
        webView.evaluateJavascript("window.__nexusDumpAll && window.__nexusDumpAll();", null)
        Toast.makeText(this, "Sesión, HttpOnly cookies, Session IDs y media extraídos", Toast.LENGTH_SHORT).show()
    }

    private fun openSessionSummaryDrawer() {
        dumpFullCurrentSession()
        val sb = SpannableStringBuilder()
        fun addSection(title: String) {
            val s = sb.length
            sb.append("\n══ $title ══\n")
            sb.setSpan(ForegroundColorSpan(Color.parseColor("#4CC2FF")), s, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            sb.setSpan(StyleSpan(Typeface.BOLD), s, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        fun addHighlight(badge: String, key: String, value: String, colorHex: String) {
            val bStart = sb.length
            sb.append("[$badge] ")
            sb.setSpan(ForegroundColorSpan(Color.parseColor(colorHex)), bStart, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            sb.setSpan(StyleSpan(Typeface.BOLD), bStart, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            sb.append("$key = ")
            val vStart = sb.length
            sb.append(value)
            sb.setSpan(ForegroundColorSpan(Color.parseColor(colorHex)), vStart, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            sb.setSpan(UnderlineSpan(), vStart, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            sb.append("\n")
        }

        val tokens = ScopeRepository.collectAllTokens()
        addSection("TOKENS DE SESION (${tokens.size})")
        tokens.take(60).forEach { t ->
            val col = if (t.type.contains("JWT")) "#FF5E7E" else if (t.type.contains("COOKIE")) "#41C8F5" else "#3EE89A"
            addHighlight(t.type, t.name, t.value, col)
        }

        val sids = ScopeRepository.sessionIds.value
        addSection("SESSION IDs (${sids.size})")
        sids.take(40).forEach { id -> addHighlight(id.kind, id.name, id.value, "#FFD166") }

        val cookies = ScopeRepository.cookies.value
        addSection("COOKIES (${cookies.size})")
        cookies.take(60).forEach { c -> addHighlight(if (c.isHttpOnlyHint) "HTTPONLY" else "COOKIE", "${c.name} (${c.domain})", c.value, "#41C8F5") }

        val storage = ScopeRepository.storage.value
        addSection("LOCALSTORAGE / SESSIONSTORAGE (${storage.size})")
        storage.take(40).forEach { st -> addHighlight(st.type.uppercase(), st.key, st.value.take(240), "#A78BFA") }

        val webEntries = ScopeRepository.entries.value.filter { it.kind.startsWith("web-") }.takeLast(50).reversed()
        addSection("APIs, CDNs Y REQUESTS (${webEntries.size})")
        webEntries.forEach { e ->
            val tag = e.cdn?.let { "CDN:$it" } ?: if ("API" in e.tags) "API" else e.method
            addHighlight(tag, e.method, e.url, if ("API" in e.tags) "#3EE89A" else "#4CC2FF")
        }

        tvDrawerBody.text = sb
        sessionDrawer.visibility = View.VISIBLE
        UiEffects.animatePanelReveal(sessionDrawer)
    }

    private fun injectNexusHookScript(view: WebView?) {
        val script = """
            (function() {
              try {
                if (!window.__nexusWebBridgeInstalled) {
                  window.__nexusWebBridgeInstalled = true;
                  var origFetch = window.fetch;
                  if (origFetch) {
                    window.fetch = function(input, init) {
                      var url = typeof input === 'string' ? input : ((input && input.url) || '');
                      var method = (init && init.method) || (input && input.method) || 'GET';
                      var reqH = {};
                      try {
                        var h = (init && init.headers) || (input && input.headers);
                        if (h && h.forEach) h.forEach(function(v, k) { reqH[k] = v; });
                        else if (h && typeof h === 'object') Object.keys(h).forEach(function(k) { reqH[k] = String(h[k]); });
                      } catch (e) {}
                      var reqBody = '';
                      try { if (init && typeof init.body === 'string') reqBody = init.body.slice(0, 4000); } catch (e) {}
                      return origFetch.apply(this, arguments).then(function(res) {
                        try {
                          var respH = {};
                          res.headers.forEach(function(v, k) { respH[k] = v; });
                          var ct = respH['content-type'] || '';
                          var absUrl = String(new URL(url, location.href).href);
                          var clone = res.clone();
                          if (/json|text|xml|javascript|svg/i.test(ct)) {
                            clone.text().then(function(txt) {
                              NexusAndroidBridge.onNetwork(JSON.stringify({
                                kind: 'web-fetch', url: absUrl, method: String(method).toUpperCase(),
                                status: res.status || 0, reqHeaders: reqH, reqBody: reqBody,
                                respHeaders: respH, respBody: String(txt || '').slice(0, 8000), ct: ct
                              }));
                            }).catch(function(){});
                          } else {
                            NexusAndroidBridge.onNetwork(JSON.stringify({
                              kind: 'web-fetch', url: absUrl, method: String(method).toUpperCase(),
                              status: res.status || 0, reqHeaders: reqH, reqBody: reqBody,
                              respHeaders: respH, respBody: '', ct: ct
                            }));
                          }
                        } catch (e) {}
                        return res;
                      });
                    };
                  }
                  var XP = XMLHttpRequest.prototype;
                  if (XP && XP.open) {
                    var oOpen = XP.open, oSend = XP.send, oSetH = XP.setRequestHeader;
                    XP.open = function(m, u) { this.__nx = { method: String(m || 'GET').toUpperCase(), url: String(u || ''), headers: {} }; return oOpen.apply(this, arguments); };
                    XP.setRequestHeader = function(k, v) { if (this.__nx) this.__nx.headers[k] = String(v); return oSetH.apply(this, arguments); };
                    XP.send = function(body) {
                      var self = this, nx = this.__nx;
                      if (nx) {
                        this.addEventListener('loadend', function() {
                          try {
                            var abs = new URL(nx.url, location.href).href;
                            var rBody = (self.responseType === '' || self.responseType === 'text') ? String(self.responseText || '').slice(0, 8000) : '';
                            NexusAndroidBridge.onNetwork(JSON.stringify({
                              kind: 'web-xhr', url: abs, method: nx.method, status: self.status || 0,
                              reqHeaders: nx.headers, reqBody: typeof body === 'string' ? body.slice(0, 4000) : '',
                              respHeaders: {}, respBody: rBody, ct: self.getResponseHeader('content-type') || ''
                            }));
                          } catch (e) {}
                        }, { once: true });
                      }
                      return oSend.apply(this, arguments);
                    };
                  }
                }
                window.__nexusDumpAll = function() {
                  try {
                    var ls = [], ss = [], media = [], svgs = [];
                    try { for (var i = 0; i < localStorage.length; i++) { var k = localStorage.key(i); ls.push({ k: k, v: String(localStorage.getItem(k) || '').slice(0, 4000) }); } } catch (e) {}
                    try { for (var j = 0; j < sessionStorage.length; j++) { var k2 = sessionStorage.key(j); ss.push({ k: k2, v: String(sessionStorage.getItem(k2) || '').slice(0, 4000) }); } } catch (e) {}
                    try {
                      var seen = {};
                      Array.prototype.slice.call(document.images || [], 0, 150).forEach(function(im) {
                        var u = im.currentSrc || im.src;
                        if (u && (/^https?:/i.test(u) || /^data:image\//i.test(u)) && !seen[u]) { seen[u] = 1; media.push(u.slice(0, 180000)); }
                      });
                      Array.prototype.slice.call(document.querySelectorAll('video, video source, audio, audio source'), 0, 60).forEach(function(v) {
                        var u = v.currentSrc || v.src || v.getAttribute('src');
                        if (u && /^https?:/i.test(u) && !seen[u]) { seen[u] = 1; media.push(u); }
                      });
                      Array.prototype.slice.call(document.querySelectorAll('svg'), 0, 30).forEach(function(s) {
                        var html = s.outerHTML || '';
                        if (html.length > 40 && html.length < 40000) svgs.push(html);
                      });
                    } catch (e) {}
                    NexusAndroidBridge.onSessionDump(JSON.stringify({ url: location.href, host: location.host, cookie: document.cookie || '', localStorage: ls, sessionStorage: ss, media: media, svgs: svgs }));
                  } catch (e) {}
                };
                setTimeout(window.__nexusDumpAll, 1200);
              } catch (e) {}
            })();
        """.trimIndent()
        view?.evaluateJavascript(script, null)
    }

    private inner class NexusJsBridge {
        @JavascriptInterface
        fun onNetwork(payloadJson: String) {
            try {
                val obj = JSONObject(payloadJson)
                val url = obj.optString("url")
                if (url.isBlank()) return
                val host = PatternEngine.extractHost(url)
                val label = labelForHost(host)
                ScopeRepository.addEntry(
                    CaptureEntry(0L, "webmail.$host", label, obj.optString("kind", "web-fetch"), obj.optString("method", "GET"), url, host = host, status = obj.optInt("status", 0), sourceFile = "Mail/Web", reqHeaders = jsonToMap(obj.optJSONObject("reqHeaders")), reqBody = obj.optString("reqBody"), respHeaders = jsonToMap(obj.optJSONObject("respHeaders")), respBody = obj.optString("respBody"), respContentType = obj.optString("ct")),
                    deduplicate = false
                )
                updateLiveStatusBanner(label)
            } catch (_: Exception) {}
        }

        @JavascriptInterface
        fun onSessionDump(payloadJson: String) {
            try {
                val obj = JSONObject(payloadJson)
                val host = obj.optString("host", "web")
                val url = obj.optString("url", "")
                val label = labelForHost(host)
                val cookie = obj.optString("cookie")
                if (cookie.isNotBlank()) ScopeRepository.parseCookieString(cookie, host, label, isHttpOnly = false)

                val storageItems = ArrayList<StorageItem>()
                parseStorageArray(obj.optJSONArray("localStorage"), "localStorage", label, storageItems)
                parseStorageArray(obj.optJSONArray("sessionStorage"), "sessionStorage", label, storageItems)
                if (storageItems.isNotEmpty()) ScopeRepository.addStorageItems(storageItems)

                val mediaItems = ArrayList<MediaAssetItem>()
                val mArr = obj.optJSONArray("media")
                if (mArr != null) {
                    for (i in 0 until mArr.length()) {
                        val u = mArr.optString(i)
                        val cls = PatternEngine.classifyMediaUrl(u) ?: ("IMAGE" to "png")
                        val isB64 = u.startsWith("data:", true)
                        mediaItems.add(MediaAssetItem(if (isB64) "b64|web|${u.hashCode()}" else "url|$u", "webmail.$host", label, if (isB64) "web_base64_${i}.${cls.second}" else u.substringBefore("?").substringAfterLast("/").ifBlank { "media.${cls.second}" }, cls.first, cls.second, if (isB64) "BASE64" else "URL", u.take(180), "", if (isB64) u else ""))
                    }
                }
                val svgArr = obj.optJSONArray("svgs")
                if (svgArr != null) {
                    for (i in 0 until svgArr.length()) {
                        val svg = svgArr.optString(i)
                        if (svg.contains("<svg", true)) mediaItems.add(MediaAssetItem("svg|web|${svg.hashCode()}", "webmail.$host", label, "inline_web_$i.svg", "SVG", "svg", "SVG_INLINE", url, "", svg, svg.length.toLong()))
                    }
                }
                if (mediaItems.isNotEmpty()) ScopeRepository.addMedia(mediaItems)
                if (url.isNotBlank()) captureNativeCookiesForUrl(url)
            } catch (_: Exception) {}
        }

        private fun parseStorageArray(arr: JSONArray?, type: String, appLabel: String, out: MutableList<StorageItem>) {
            if (arr == null) return
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val k = item.optString("k")
                val v = item.optString("v")
                if (k.isNotBlank()) out.add(StorageItem(k, v, type, PatternEngine.looksLikeAuthKey(k, v), PatternEngine.isJwt(v), appLabel))
            }
        }

        private fun jsonToMap(obj: JSONObject?): Map<String, String> {
            if (obj == null) return emptyMap()
            val out = LinkedHashMap<String, String>()
            val keys = obj.keys()
            while (keys.hasNext()) { val k = keys.next(); out[k] = obj.optString(k) }
            return out
        }
    }

    companion object {
        const val EXTRA_URL = "extra_url"
    }
}
