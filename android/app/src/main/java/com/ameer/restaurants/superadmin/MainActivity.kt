package com.ameer.restaurants.superadmin

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.widget.Toast
import android.webkit.JavascriptInterface
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient

class MainActivity : Activity() {
    private lateinit var webView: WebView
    private val dashboardUrl =
        "https://ameer-restaurants-menu-test.pages.dev/superadmin.html"
    private val allowedHost = "ameer-restaurants-menu-test.pages.dev"

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.rgb(9, 9, 9)
        window.navigationBarColor = Color.rgb(9, 9, 9)
        window.decorView.systemUiVisibility = 0

        webView = WebView(this).apply {
            addJavascriptInterface(AndroidNotificationBridge(this@MainActivity), "AmeerAndroid")
            setBackgroundColor(Color.rgb(11, 11, 10))
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.databaseEnabled = true
            settings.loadsImagesAutomatically = true
            settings.javaScriptCanOpenWindowsAutomatically = false
            settings.setSupportMultipleWindows(false)
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
            CookieManager.getInstance().setAcceptCookie(true)
            CookieManager.getInstance().setAcceptThirdPartyCookies(this, true)
            webViewClient = object : WebViewClient() {
                override fun onPageFinished(view: WebView, url: String) {
                    super.onPageFinished(view, url)
                    if (url.startsWith("https://$allowedHost/")) {
                        val appOnlyTheme = """
                            (function() {
                              if (document.getElementById('ameer-android-app-theme')) return;
                              var s = document.createElement('style');
                              s.id = 'ameer-android-app-theme';
                              s.textContent = `
                                :root {
                                  --bg:#0b0b0a !important; --surface:#171715 !important;
                                  --ink:#f4efe4 !important; --muted:#aaa394 !important;
                                  --accent:#d6ad63 !important; --border:rgba(214,173,99,.2) !important;
                                }
                                html,body { background:#0b0b0a !important; color:#f4efe4 !important; }
                                .side-rail { background:linear-gradient(165deg,#171512,#090909) !important; border-color:rgba(214,173,99,.2) !important; }
                                .brand-mark,.kpi-icon { background:linear-gradient(145deg,#302516,#15120d) !important; color:#f0cc86 !important; border-color:#c99a4e !important; }
                                .rail-nav a.active,.rail-nav a:hover { background:rgba(214,173,99,.14) !important; color:#fff !important; }
                                .welcome-panel { background:radial-gradient(circle at 80% 20%,rgba(214,173,99,.16),transparent 30%),linear-gradient(115deg,#1b1915,#0d0d0c) !important; border:1px solid rgba(214,173,99,.25) !important; }
                                .welcome-copy h1 em,.eyebrow,.section-kicker { color:#e3bd78 !important; }
                                .panel,.card,.kpi,.restaurant-card,.applications-panel,.toolbar-panel,.plan-card,.dialog-card,.create-accordion,.plan-details,.super-notification-panel {
                                  background:#171715 !important; color:#f4efe4 !important; border-color:rgba(214,173,99,.18) !important;
                                }
                                input,select,textarea,.search-field { background:#10100f !important; color:#f4efe4 !important; border-color:rgba(214,173,99,.25) !important; }
                                .btn,.btn.accent { background:linear-gradient(135deg,#e4c47f,#ad7d3d) !important; color:#17120a !important; border:0 !important; }
                                .btn.ghost { background:#25231e !important; color:#ead9b7 !important; border:1px solid rgba(214,173,99,.25) !important; }
                                .app-footer { color:#a99d88 !important; border-color:rgba(214,173,99,.16) !important; }
                              `;
                              document.head.appendChild(s);
                            })();
                        """.trimIndent()
                        view.evaluateJavascript(appOnlyTheme, null)
                        view.evaluateJavascript(
                            """
                            (function() {
                              window.enableSuperSystemNotifications = function() {
                                if (window.AmeerAndroid && window.AmeerAndroid.enableNotifications) {
                                  window.AmeerAndroid.enableNotifications();
                                } else if (typeof toast === "function") {
                                  toast("إشعارات التطبيق غير متاحة حالياً.");
                                }
                              };
                            })();
                            """.trimIndent(),
                            null
                        )
                    }
                }

                override fun shouldOverrideUrlLoading(
                    view: WebView,
                    request: WebResourceRequest
                ): Boolean {
                    val uri = request.url
                    if (uri.scheme == "https" && uri.host == allowedHost) return false
                    if (uri.scheme == "mailto" || uri.scheme == "tel" ||
                        uri.scheme == "https" || uri.scheme == "http") {
                        return try {
                            startActivity(Intent(Intent.ACTION_VIEW, uri))
                            true
                        } catch (_: Exception) {
                            true
                        }
                    }
                    return true
                }
            }
        }
        setContentView(webView)
        SuperadminNotificationWorker.schedule(this)
        if (android.os.Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
            android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(
                arrayOf(android.Manifest.permission.POST_NOTIFICATIONS),
                7301
            )
        }
        if (savedInstanceState == null) webView.loadUrl(dashboardUrl)
        else webView.restoreState(savedInstanceState)
    }

    internal fun enableAppNotifications() {
        SuperadminNotificationWorker.schedule(this)
        if (android.os.Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
            android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(
                arrayOf(android.Manifest.permission.POST_NOTIFICATIONS),
                7301
            )
            Toast.makeText(this, "اسمح بإشعارات AMEER من نافذة النظام.", Toast.LENGTH_LONG).show()
        } else {
            Toast.makeText(this, "تم تفعيل فحص إشعارات الإدارة العليا داخل التطبيق.", Toast.LENGTH_LONG).show()
        }
    }

    class AndroidNotificationBridge(private val activity: MainActivity) {
        @JavascriptInterface
        fun enableNotifications() {
            activity.runOnUiThread { activity.enableAppNotifications() }
        }
    }

    override fun onBackPressed() {
        if (::webView.isInitialized && webView.canGoBack()) webView.goBack()
        else super.onBackPressed()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        webView.saveState(outState)
        super.onSaveInstanceState(outState)
    }

    override fun onDestroy() {
        if (::webView.isInitialized) {
            webView.stopLoading()
            webView.destroy()
        }
        super.onDestroy()
    }
}
