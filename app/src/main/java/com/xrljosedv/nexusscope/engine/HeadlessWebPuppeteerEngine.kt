package com.xrljosedv.nexusscope.engine

import android.annotation.SuppressLint
import android.content.Context
import android.net.http.SslError
import android.os.Handler
import android.os.Looper
import android.webkit.CookieManager
import android.webkit.JavascriptInterface
import android.webkit.SslErrorHandler
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.CookieItem
import com.xrljosedv.nexusscope.model.MediaAssetItem
import com.xrljosedv.nexusscope.model.StorageItem
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean

object HeadlessWebPuppeteerEngine {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val workerScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val queue = ConcurrentLinkedQueue<CrawlTask>()
    private val recentlyCrawled = ConcurrentHashMap<String, Long>()
    private val running = AtomicBoolean(false)
    @Volatile var autoBackgroundEnabled: Boolean = false

    private const val CHROME_MOBILE_UA =
        "Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"

    data class CrawlTask(
        val url: String,
        val packageName: String,
        val appName: String,
        val autoScrollSteps: Int = 3,
        val stayMs: Long = 7500L
    )

    fun enqueueTarget(
        context: Context,
        url: String,
        packageName: String,
        appName: String,
        autoScrollSteps: Int = 2,
        force: Boolean = false
    ) {
        if (!force && !autoBackgroundEnabled) return
        val clean = url.trim()
        if (!clean.startsWith("http://", true) && !clean.startsWith("https://", true)) return
        if (SdkNoiseFilter.isAdOrSdkHost(clean)) return

        val key = "$packageName|${clean.substringBefore('#')}"
        val now = System.currentTimeMillis()
        if (!force && now - (recentlyCrawled[key] ?: 0L) < 180_000L) return
        recentlyCrawled[key] = now

        if (queue.size >= 4) return
        queue.offer(CrawlTask(clean, packageName, appName, autoScrollSteps))
        drainNext(context.applicationContext)
    }

    private fun drainNext(appContext: Context) {
        if (!running.compareAndSet(false, true)) return
        val task = queue.poll()
        if (task == null) {
            running.set(false)
            return
        }
        mainHandler.post { runHeadlessSession(appContext, task) }
    }

    @SuppressLint("SetJavaScriptEnabled", "JavascriptInterface")
    private fun runHeadlessSession(appContext: Context, task: CrawlTask) {
        var webView: WebView? = null
        val finished = AtomicBoolean(false)

        fun finishSession() {
            if (!finished.compareAndSet(false, true)) return
            mainHandler.post {
                try {
                    webView?.stopLoading()
                    webView?.removeJavascriptInterface("NexusPuppeteer")
                    webView?.destroy()
                } catch (_: Throwable) {
                } finally {
                    webView = null
                    running.set(false)
                    drainNext(appContext)
                }
            }
        }

        try {
            val wv = WebView(appContext)
            webView = wv
            wv.layout(0, 0, 1080, 2220)

            with(wv.settings) {
                javaScriptEnabled = true
                domStorageEnabled = true
                databaseEnabled = true
                mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
                userAgentString = CHROME_MOBILE_UA
                mediaPlaybackRequiresUserGesture = true
                loadsImagesAutomatically = false
                blockNetworkImage = true
                cacheMode = WebSettings.LOAD_DEFAULT
            }

            CookieManager.getInstance().setAcceptCookie(true)
            CookieManager.getInstance().setAcceptThirdPartyCookies(wv, true)
            wv.addJavascriptInterface(PuppeteerJsBridge(task), "NexusPuppeteer")

            wv.webViewClient = object : WebViewClient() {
                override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
                    handler?.proceed()
                }

                override fun shouldInterceptRequest(view: WebView?, request: WebResourceRequest?): WebResourceResponse? {
                    val reqUrl = request?.url?.toString().orEmpty()
                    if (reqUrl.startsWith("http", true) && !SdkNoiseFilter.isAdOrSdkHost(reqUrl)) {
                        recordCapturedRequest(
                            task = task,
                            method = request?.method ?: "GET",
                            url = reqUrl,
                            status = 0,
                            reqHeaders = request?.requestHeaders ?: emptyMap(),
                            reqBody = "",
                            respHeaders = emptyMap(),
                            respBody = "",
                            source = "PUPPETEER-NET"
                        )
                    }
                    return super.shouldInterceptRequest(view, request)
                }

                override fun onPageFinished(view: WebView?, url: String?) {
                    super.onPageFinished(view, url)
                    val activeUrl = url ?: task.url
                    captureCookies(activeUrl, task)
                    view?.evaluateJavascript(PUPPETEER_HOOK_JS, null)

                    for (step in 1..task.autoScrollSteps) {
                        mainHandler.postDelayed({
                            if (!finished.get()) {
                                view?.evaluateJavascript(
                                    """
                                    (function(){
                                      try { window.scrollBy(0, Math.max(600, window.innerHeight * 0.85)); } catch(e){}
                                      if (window.__nexusDumpAll) window.__nexusDumpAll();
                                    })();
                                    """.trimIndent(),
                                    null
                                )
                            }
                        }, step * 1800L)
                    }

                    mainHandler.postDelayed({
                        if (!finished.get()) {
                            captureCookies(activeUrl, task)
                            view?.evaluateJavascript("try{if(window.__nexusDumpAll) window.__nexusDumpAll();}catch(e){}", null)
                        }
                    }, (task.stayMs - 1200L).coerceAtLeast(2500L))
                }
            }

            wv.loadUrl(task.url)
            mainHandler.postDelayed({ finishSession() }, task.stayMs)
        } catch (_: Throwable) {
            finishSession()
        }
    }

    private fun captureCookies(url: String, task: CrawlTask) {
        workerScope.launch {
            try {
                val rawCookie = CookieManager.getInstance().getCookie(url).orEmpty()
                if (rawCookie.isBlank()) return@launch
                val host = PatternEngine.extractHost(url)
                ScopeRepository.parseCookieString(rawCookie, host, task.appName, isHttpOnly = false)
                val items = rawCookie.split(";").mapNotNull { part ->
                    val idx = part.indexOf('=')
                    if (idx <= 0) return@mapNotNull null
                    val k = part.substring(0, idx).trim()
                    val v = part.substring(idx + 1).trim()
                    if (k.isBlank()) return@mapNotNull null
                    CookieItem(k, v, host, PatternEngine.looksLikeAuthKey(k, v), PatternEngine.isJwt(v), false, task.appName)
                }
                if (items.isNotEmpty()) ScopeRepository.addCookies(items)
            } catch (_: Throwable) {
            }
        }
    }

    private fun recordCapturedRequest(
        task: CrawlTask,
        method: String,
        url: String,
        status: Int,
        reqHeaders: Map<String, String>,
        reqBody: String,
        respHeaders: Map<String, String>,
        respBody: String,
        source: String
    ) {
        workerScope.launch {
            try {
                val ct = respHeaders.entries.firstOrNull { it.key.equals("content-type", true) }?.value.orEmpty()
                val isApi = PatternEngine.isApi(url, method, ct) ||
                    ct.contains("json", true) || ct.contains("event-stream", true)
                val tags = LinkedHashSet<String>().apply {
                    add("NET")
                    add("LIVE")
                    add("PUPPETEER")
                    if (isApi) add("API")
                }

                val classified = PatternEngine.classifyEntry(
                    CaptureEntry(
                        id = 0L,
                        packageName = task.packageName,
                        appName = task.appName,
                        kind = "puppeteer-headless",
                        method = method.uppercase(),
                        url = url,
                        host = PatternEngine.extractHost(url),
                        status = status,
                        sourceFile = source,
                        reqHeaders = reqHeaders,
                        reqBody = reqBody.take(12_000),
                        respHeaders = respHeaders,
                        respBody = respBody.take(24_000),
                        respContentType = ct,
                        tags = tags,
                        apiType = if (isApi) "puppeteer_api" else null
                    )
                )
                ScopeRepository.addEntry(classified, deduplicate = true)

                val realCreds = RealTokenApiKeyEngine.extractFromLiveEntry(classified)
                if (realCreds.isNotEmpty()) ScopeRepository.addRealCredentials(realCreds)

                val mediaCls = PatternEngine.classifyMediaUrl(url, ct)
                if (mediaCls != null) {
                    ScopeRepository.addMedia(
                        listOf(
                            MediaAssetItem(
                                id = "pup|${task.packageName}|${url.hashCode()}",
                                packageName = task.packageName,
                                appName = task.appName,
                                label = url.substringAfterLast('/').substringBefore('?').ifBlank { "media.${mediaCls.second}" },
                                mediaType = mediaCls.first,
                                formatExt = mediaCls.second,
                                sourceKind = "PUPPETEER",
                                urlOrEntryPath = url,
                                isLiveReal = true
                            )
                        )
                    )
                }
            } catch (_: Throwable) {
            }
        }
    }

    private class PuppeteerJsBridge(private val task: CrawlTask) {

        @JavascriptInterface
        fun onNetwork(jsonPayload: String) {
            workerScope.launch {
                try {
                    val obj = JSONObject(jsonPayload)
                    val url = obj.optString("url").trim()
                    if (!url.startsWith("http", true) && !url.startsWith("ws", true)) return@launch
                    recordCapturedRequest(
                        task = task,
                        method = obj.optString("method", "GET"),
                        url = url,
                        status = obj.optInt("status", 200),
                        reqHeaders = jsonObjectToMap(obj.optJSONObject("reqHeaders")),
                        reqBody = obj.optString("reqBody", ""),
                        respHeaders = jsonObjectToMap(obj.optJSONObject("respHeaders")),
                        respBody = obj.optString("respBody", ""),
                        source = "PUPPETEER-JS"
                    )
                } catch (_: Throwable) {
                }
            }
        }

        @JavascriptInterface
        fun onStateDump(jsonPayload: String) {
            workerScope.launch {
                try {
                    val obj = JSONObject(jsonPayload)
                    val storageItems = ArrayList<StorageItem>()

                    fun parseStorage(arr: JSONArray?, type: String) {
                        if (arr == null) return
                        for (i in 0 until arr.length()) {
                            val item = arr.optJSONObject(i) ?: continue
                            val k = item.optString("k")
                            val v = item.optString("v")
                            if (k.isBlank()) continue
                            storageItems.add(StorageItem(k, v.take(4000), type, PatternEngine.looksLikeAuthKey(k, v), PatternEngine.isJwt(v), task.appName))
                            val creds = RealTokenApiKeyEngine.scanText("$k=$v", task.packageName, task.appName, "PUPPETEER_$type", k)
                            if (creds.isNotEmpty()) ScopeRepository.addRealCredentials(creds)
                        }
                    }

                    parseStorage(obj.optJSONArray("localStorage"), "localStorage")
                    parseStorage(obj.optJSONArray("sessionStorage"), "sessionStorage")
                    if (storageItems.isNotEmpty()) ScopeRepository.addStorageItems(storageItems)

                    val links = obj.optJSONArray("discoveredEndpoints")
                    if (links != null) {
                        for (i in 0 until minOf(links.length(), 80)) {
                            val u = links.optString(i).trim()
                            if (u.startsWith("http", true) && !SdkNoiseFilter.isAdOrSdkHost(u)) {
                                recordCapturedRequest(task, "DOM", u, 200, emptyMap(), "", emptyMap(), "", "PUPPETEER-DOM")
                            }
                        }
                    }

                    val nextData = obj.optString("nextData", "")
                    if (nextData.length > 20) {
                        val creds = RealTokenApiKeyEngine.scanText(nextData, task.packageName, task.appName, "PUPPETEER_NEXTDATA", "__NEXT_DATA__")
                        if (creds.isNotEmpty()) ScopeRepository.addRealCredentials(creds)
                    }
                } catch (_: Throwable) {
                }
            }
        }

        private fun jsonObjectToMap(obj: JSONObject?): Map<String, String> {
            if (obj == null) return emptyMap()
            val out = LinkedHashMap<String, String>()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                out[k] = obj.optString(k)
            }
            return out
        }
    }

    private val PUPPETEER_HOOK_JS = """
        (function() {
          if (window.__nexusPuppeteerInstalled) return;
          window.__nexusPuppeteerInstalled = true;

          const sendNet = (payload) => {
            try { NexusPuppeteer.onNetwork(JSON.stringify(payload)); } catch (e) {}
          };

          const origFetch = window.fetch;
          if (origFetch) {
            window.fetch = async function(input, init) {
              const url = (typeof input === 'string') ? input : (input && input.url) || '';
              const method = (init && init.method) || (input && input.method) || 'GET';
              const reqHeaders = {};
              try {
                const h = (init && init.headers) || (input && input.headers);
                if (h && h.forEach) h.forEach((v, k) => reqHeaders[k] = String(v));
                else if (h && typeof h === 'object') Object.keys(h).forEach(k => reqHeaders[k] = String(h[k]));
              } catch (e) {}
              let reqBody = '';
              try { if (init && init.body) reqBody = typeof init.body === 'string' ? init.body : JSON.stringify(init.body); } catch (e) {}

              const res = await origFetch.apply(this, arguments);
              try {
                const clone = res.clone();
                const respHeaders = {};
                clone.headers.forEach((v, k) => respHeaders[k] = String(v));
                const txt = await clone.text();
                sendNet({ url, method, status: res.status, reqHeaders, reqBody: reqBody.slice(0, 8000), respHeaders, respBody: txt.slice(0, 16000) });
              } catch (e) {}
              return res;
            };
          }

          const origOpen = XMLHttpRequest.prototype.open;
          const origSend = XMLHttpRequest.prototype.send;
          const origSetHdr = XMLHttpRequest.prototype.setRequestHeader;
          XMLHttpRequest.prototype.open = function(m, u) {
            this.__nxMethod = m;
            this.__nxUrl = u;
            this.__nxHeaders = {};
            return origOpen.apply(this, arguments);
          };
          XMLHttpRequest.prototype.setRequestHeader = function(k, v) {
            try { this.__nxHeaders[k] = String(v); } catch (e) {}
            return origSetHdr.apply(this, arguments);
          };
          XMLHttpRequest.prototype.send = function(body) {
            this.addEventListener('loadend', () => {
              try {
                sendNet({
                  url: this.responseURL || this.__nxUrl || '',
                  method: this.__nxMethod || 'GET',
                  status: this.status || 0,
                  reqHeaders: this.__nxHeaders || {},
                  reqBody: body ? String(body).slice(0, 8000) : '',
                  respHeaders: {},
                  respBody: typeof this.responseText === 'string' ? this.responseText.slice(0, 16000) : ''
                });
              } catch (e) {}
            });
            return origSend.apply(this, arguments);
          };

          const OrigWS = window.WebSocket;
          if (OrigWS) {
            window.WebSocket = function(url, protocols) {
              sendNet({ url: String(url), method: 'WS', status: 101, reqHeaders: {}, reqBody: '', respHeaders: {}, respBody: '' });
              return protocols ? new OrigWS(url, protocols) : new OrigWS(url);
            };
            window.WebSocket.prototype = OrigWS.prototype;
          }

          const OrigES = window.EventSource;
          if (OrigES) {
            window.EventSource = function(url, cfg) {
              sendNet({ url: String(url), method: 'SSE', status: 200, reqHeaders: {}, reqBody: '', respHeaders: {}, respBody: '' });
              return cfg ? new OrigES(url, cfg) : new OrigES(url);
            };
            window.EventSource.prototype = OrigES.prototype;
          }

          window.__nexusDumpAll = function() {
            const ls = [], ss = [], eps = new Set();
            try { for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); ls.push({ k, v: localStorage.getItem(k) }); } } catch (e) {}
            try { for (let i = 0; i < sessionStorage.length; i++) { const k = sessionStorage.key(i); ss.push({ k, v: sessionStorage.getItem(k) }); } } catch (e) {}
            try {
              document.querySelectorAll('a[href],script[src],iframe[src],img[src],video[src],source[src]').forEach(el => {
                const u = el.href || el.src;
                if (u && /^https?:\/\//i.test(u)) eps.add(u);
              });
              performance.getEntriesByType('resource').forEach(r => { if (r.name) eps.add(r.name); });
            } catch (e) {}
            let nextData = '';
            try {
              const nd = document.getElementById('__NEXT_DATA__');
              if (nd) nextData = nd.textContent.slice(0, 20000);
            } catch (e) {}
            try {
              NexusPuppeteer.onStateDump(JSON.stringify({
                localStorage: ls,
                sessionStorage: ss,
                discoveredEndpoints: Array.from(eps).slice(0, 80),
                nextData
              }));
            } catch (e) {}
          };
        })();
    """.trimIndent()
}
