package com.ameer.restaurants.superadmin

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.webkit.CookieManager
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class SuperadminNotificationWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : Worker(appContext, workerParams) {

    companion object {
        private const val WORK_NAME = "ameer_superadmin_background_notifications"
        private const val CHANNEL_ID = "ameer_superadmin_alerts"
        private const val PREFS_NAME = "ameer_superadmin_notification_worker"
        private const val DASHBOARD_URL =
            "https://ameer-restaurants-menu-test.pages.dev/superadmin.html"
        private const val ALLOWED_HOST = "ameer-restaurants-menu-test.pages.dev"

        fun schedule(context: Context) {
            val request = PeriodicWorkRequestBuilder<SuperadminNotificationWorker>(
                15, TimeUnit.MINUTES
            ).build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.UPDATE,
                request
            )
        }
    }

    override fun doWork(): Result {
        if (Build.VERSION.SDK_INT >= 33 &&
            applicationContext.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) return Result.success()

        createNotificationChannel()

        val latch = CountDownLatch(1)
        val finished = AtomicBoolean(false)
        val payload = AtomicReference<String?>(null)
        val webViewRef = AtomicReference<WebView?>(null)
        val mainHandler = Handler(Looper.getMainLooper())

        val finish: (String) -> Unit = { value ->
            if (finished.compareAndSet(false, true)) {
                payload.set(value)
                mainHandler.post {
                    webViewRef.getAndSet(null)?.let { view ->
                        try {
                            view.stopLoading()
                            view.removeJavascriptInterface("AmeerNotify")
                            view.destroy()
                        } catch (_: Exception) {
                        }
                    }
                    latch.countDown()
                }
            }
        }

        mainHandler.post {
            try {
                val view = WebView(applicationContext)
                webViewRef.set(view)
                view.settings.javaScriptEnabled = true
                view.settings.domStorageEnabled = true
                view.settings.databaseEnabled = true
                view.settings.loadsImagesAutomatically = false
                view.settings.blockNetworkImage = true
                CookieManager.getInstance().setAcceptCookie(true)
                view.addJavascriptInterface(JsBridge(finish), "AmeerNotify")
                view.webViewClient = object : WebViewClient() {
                    override fun shouldOverrideUrlLoading(
                        view: WebView,
                        url: String
                    ): Boolean {
                        return !url.startsWith("https://$ALLOWED_HOST/")
                    }

                    override fun onPageFinished(view: WebView, url: String) {
                        if (!url.startsWith("https://$ALLOWED_HOST/")) return
                        view.postDelayed({
                            if (finished.get()) return@postDelayed
                            view.evaluateJavascript(
                                """
                                (async function() {
                                  try {
                                    if (typeof supabase === "undefined" ||
                                        typeof refreshSuperNotifications !== "function") {
                                      AmeerNotify.onResult("__NOT_READY__");
                                      return;
                                    }
                                    const auth = await supabase.auth.getSession();
                                    if (auth.error || !auth.data || !auth.data.session) {
                                      AmeerNotify.onResult("__NO_SESSION__");
                                      return;
                                    }
                                    await refreshSuperNotifications();
                                    const items = Array.isArray(superNotificationRows)
                                      ? superNotificationRows : [];
                                    const read = typeof getSuperReadIds === "function"
                                      ? Array.from(getSuperReadIds()) : [];
                                    AmeerNotify.onResult(JSON.stringify({items: items, read: read}));
                                  } catch (error) {
                                    AmeerNotify.onResult("__ERROR__");
                                  }
                                })();
                                """.trimIndent(),
                                null
                            )
                        }, 7000)
                    }
                }
                view.loadUrl(DASHBOARD_URL)
            } catch (_: Exception) {
                finish("__ERROR__")
            }
        }

        val completed = latch.await(55, TimeUnit.SECONDS)
        if (!completed) {
            finish("__TIMEOUT__")
            return Result.retry()
        }

        val json = payload.get() ?: return Result.retry()
        if (json.startsWith("__")) return Result.success()

        return try {
            processNotifications(json)
            Result.success()
        } catch (_: Exception) {
            Result.retry()
        }
    }

    private fun processNotifications(json: String) {
        val root = JSONObject(json)
        val items = root.optJSONArray("items") ?: JSONArray()
        val readArray = root.optJSONArray("read") ?: JSONArray()
        val readIds = mutableSetOf<String>()
        for (index in 0 until readArray.length()) {
            readIds.add(readArray.optString(index))
        }

        val prefs = applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val knownIds = prefs.getStringSet("known_ids", emptySet())?.toMutableSet()
            ?: mutableSetOf()
        val baselineDone = prefs.getBoolean("baseline_done", false)

        val currentIds = mutableSetOf<String>()
        val newItems = mutableListOf<JSONObject>()
        for (index in 0 until items.length()) {
            val item = items.optJSONObject(index) ?: continue
            val id = item.optString("id")
            if (id.isBlank()) continue
            currentIds.add(id)
            if (baselineDone && id !in knownIds && id !in readIds) {
                newItems.add(item)
            }
        }

        if (!baselineDone) {
            knownIds.addAll(currentIds)
            prefs.edit()
                .putStringSet("known_ids", knownIds)
                .putBoolean("baseline_done", true)
                .apply()
            return
        }

        newItems.forEach { item ->
            val id = item.optString("id")
            val title = item.optString("title", "إشعار جديد — الإدارة العليا")
            val detail = item.optString("detail", "لديك تحديث جديد")
            showNotification(id, title, detail)
        }

        knownIds.addAll(currentIds)
        knownIds.addAll(readIds)
        prefs.edit().putStringSet("known_ids", knownIds).apply()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < 26) return
        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE)
            as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            "إشعارات الإدارة العليا",
            NotificationManager.IMPORTANCE_DEFAULT
        ).apply {
            description = "تنبيهات طلبات الانضمام والاشتراكات الجديدة"
        }
        manager.createNotificationChannel(channel)
    }

    private fun showNotification(id: String, title: String, detail: String) {
        val intent = Intent(applicationContext, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            applicationContext,
            id.hashCode(),
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notification = NotificationCompat.Builder(applicationContext, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(detail)
            .setStyle(NotificationCompat.BigTextStyle().bigText(detail))
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .build()
        NotificationManagerCompat.from(applicationContext)
            .notify(id.hashCode(), notification)
    }

    private class JsBridge(private val callback: (String) -> Unit) {
        @JavascriptInterface
        fun onResult(value: String) {
            callback(value)
        }
    }
}
