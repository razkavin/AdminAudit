package id.razka.adminaudit;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pengirim webhook Discord asynchronous dengan bounded queue, batching, dan backoff 429.
 * Seluruh state batch hanya diakses oleh satu worker executor untuk menghindari race
 * antara scheduler dan proses shutdown.
 */
public final class WebhookDispatcher {

    private static final int QUEUE_CAPACITY = 512;
    private static final int MAX_LINES_PER_BATCH = 15;
    private static final int MAX_BODY_CHARS = 1850;
    private static final int NORMAL_REQUEST_TIMEOUT_SECONDS = 5;
    private static final int SHUTDOWN_REQUEST_TIMEOUT_SECONDS = 2;
    private static final long SHUTDOWN_DRAIN_SECONDS = 7;
    private static final long SHUTDOWN_AWAIT_SECONDS = 10;

    private static final Set<String> ALLOWED_HOSTS = Set.of(
            "discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"
    );
    private static final Pattern RETRY_AFTER_JSON =
            Pattern.compile("\"retry_after\"\\s*:\\s*(\\d+(?:\\.\\d+)?)");
    private static final Pattern WEBHOOK_PATH =
            Pattern.compile("^/api/webhooks/\\d+/[A-Za-z0-9._-]+/?$");

    private final URI webhookUri;
    private final HttpClient httpClient;
    private final ArrayBlockingQueue<String> queue = new ArrayBlockingQueue<>(QUEUE_CAPACITY);
    private final AtomicInteger droppedCount = new AtomicInteger(0);
    private final ScheduledExecutorService executor;
    private final Logger logger;
    private final int flushIntervalSeconds;

    // Diakses hanya oleh thread AdminAudit-Webhook.
    private String pendingBatch = null;
    private long nextAllowedPostMs = 0L;
    private long lastErrorLogMs = 0L;

    public WebhookDispatcher(String webhookUrl, int flushIntervalSeconds, Logger logger) {
        this.logger = logger;
        this.flushIntervalSeconds = Math.max(2, Math.min(30, flushIntervalSeconds));
        this.webhookUri = validateWebhookUri(webhookUrl);
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        this.executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "AdminAudit-Webhook");
            t.setDaemon(true);
            return t;
        });
    }

    private static URI validateWebhookUri(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank() || rawUrl.contains("GANTI_DENGAN_")) {
            return null;
        }
        try {
            URI uri = URI.create(rawUrl.trim());
            String scheme = uri.getScheme();
            String host = uri.getHost();
            String path = uri.getPath();

            if (scheme == null || !scheme.equalsIgnoreCase("https")) return null;
            if (host == null || !ALLOWED_HOSTS.contains(host.toLowerCase(Locale.ROOT))) return null;
            if (uri.getUserInfo() != null) return null;
            if (uri.getPort() != -1 && uri.getPort() != 443) return null;
            if (uri.getQuery() != null || uri.getFragment() != null) return null;
            if (path == null || !WEBHOOK_PATH.matcher(path).matches()) return null;

            return uri;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    public boolean isConfigured() {
        return webhookUri != null;
    }

    public void start() {
        if (!isConfigured()) return;
        executor.scheduleWithFixedDelay(
                this::flushSafe,
                flushIntervalSeconds,
                flushIntervalSeconds,
                TimeUnit.SECONDS
        );
    }

    public void enqueue(String line) {
        if (!isConfigured() || line == null || line.isBlank()) return;
        if (!queue.offer(line)) {
            droppedCount.incrementAndGet();
        }
    }

    private void enqueueShutdownMessage(String line) {
        if (line == null || line.isBlank()) return;
        if (queue.offer(line)) return;

        // Prioritaskan penanda shutdown. Jika antrean penuh, buang satu item tertua
        // dan hitung sebagai dropped agar kehilangan log tetap terlihat.
        if (queue.poll() != null) {
            droppedCount.incrementAndGet();
        }
        if (!queue.offer(line)) {
            droppedCount.incrementAndGet();
        }
    }

    private void flushSafe() {
        try {
            flushInternal(false);
        } catch (Throwable t) {
            throttledWarn("Gagal memproses batch webhook: " + t.getClass().getSimpleName());
        }
    }

    /**
     * Mengirim maksimal satu batch. false berarti belum aman/berhasil untuk lanjut
     * (misalnya rate-limit atau kegagalan jaringan); true berarti batch sudah diproses.
     */
    private boolean flushInternal(boolean shuttingDown) {
        if (!isConfigured()) return true;

        if (pendingBatch != null) {
            if (System.currentTimeMillis() < nextAllowedPostMs) {
                return false;
            }
            if (!postJson(pendingBatch, shuttingDown
                    ? SHUTDOWN_REQUEST_TIMEOUT_SECONDS
                    : NORMAL_REQUEST_TIMEOUT_SECONDS)) {
                return false;
            }
            pendingBatch = null;
        }

        List<String> lines = new ArrayList<>(MAX_LINES_PER_BATCH);
        int dropped = droppedCount.getAndSet(0);
        if (dropped > 0) {
            lines.add("[WARN] " + dropped + " log terlewat karena antrean penuh (indikasi spam/rate limit).");
        }

        int currentLen = 0;
        while (lines.size() < MAX_LINES_PER_BATCH) {
            String next = queue.peek();
            if (next == null) break;
            int added = next.length() + 1;
            if (!lines.isEmpty() && currentLen + added > MAX_BODY_CHARS) {
                break;
            }
            lines.add(queue.poll());
            currentLen += added;
        }

        if (lines.isEmpty()) return true;

        String body = "```\n" + String.join("\n", lines) + "\n```";
        String payload = "{\"content\":\"" + jsonEscape(body)
                + "\",\"allowed_mentions\":{\"parse\":[]}}";

        if (!postJson(payload, shuttingDown
                ? SHUTDOWN_REQUEST_TIMEOUT_SECONDS
                : NORMAL_REQUEST_TIMEOUT_SECONDS)) {
            pendingBatch = payload;
            return false;
        }
        return true;
    }

    private boolean postJson(String payload, int timeoutSeconds) {
        try {
            HttpRequest request = HttpRequest.newBuilder(webhookUri)
                    .timeout(Duration.ofSeconds(timeoutSeconds))
                    .header("Content-Type", "application/json; charset=utf-8")
                    .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> response = httpClient.send(
                    request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = response.statusCode();

            if (code >= 200 && code < 300) {
                return true;
            }
            if (code == 429) {
                long waitMs = parseRetryAfterMs(response);
                nextAllowedPostMs = System.currentTimeMillis() + waitMs;
                throttledWarn("Discord webhook kena rate-limit (429), tahan "
                        + (waitMs / 1000.0) + " detik.");
                return false;
            }

            throttledWarn("Discord webhook menolak kiriman (HTTP " + code + "). Periksa URL webhook.");
            // Jangan retry selamanya untuk 4xx permanen (selain 429).
            return code >= 400 && code < 500;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return false;
        } catch (Exception ex) {
            throttledWarn("Koneksi webhook gagal: " + ex.getClass().getSimpleName());
            return false;
        }
    }

    private static long parseRetryAfterMs(HttpResponse<String> response) {
        String header = response.headers().firstValue("Retry-After").orElse(null);
        if (header != null) {
            try {
                double sec = Double.parseDouble(header.trim());
                return clampDelayMs(sec);
            } catch (NumberFormatException ignored) {
                // fallback ke body JSON
            }
        }

        String body = response.body();
        if (body != null) {
            Matcher matcher = RETRY_AFTER_JSON.matcher(body);
            if (matcher.find()) {
                try {
                    return clampDelayMs(Double.parseDouble(matcher.group(1)));
                } catch (NumberFormatException ignored) {
                    // fallback default
                }
            }
        }
        return 3000L;
    }

    private static long clampDelayMs(double seconds) {
        double clamped = Math.max(1.0, Math.min(60.0, seconds));
        return (long) (clamped * 1000.0);
    }

    private void throttledWarn(String msg) {
        long now = System.currentTimeMillis();
        if (now - lastErrorLogMs >= 30_000L) {
            lastErrorLogMs = now;
            logger.warning("[AdminAudit] " + msg);
        }
    }

    private void flushRemainingOnShutdown() {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(SHUTDOWN_DRAIN_SECONDS);

        while (System.nanoTime() < deadline) {
            if (queue.isEmpty() && pendingBatch == null && droppedCount.get() == 0) {
                return;
            }
            if (!flushInternal(true)) {
                break;
            }
        }

        int queued = queue.size();
        int pending = pendingBatch == null ? 0 : 1;
        int dropped = droppedCount.get();
        if (queued > 0 || pending > 0 || dropped > 0) {
            logger.warning("[AdminAudit] Shutdown selesai dengan log yang belum terkirim: "
                    + queued + " antrean, " + pending + " batch tertunda, " + dropped
                    + " log terlewat. Periksa koneksi/rate-limit Discord.");
        }
    }

    public void shutdownAndFlush(String finalMessage) {
        if (!isConfigured()) {
            executor.shutdownNow();
            return;
        }

        enqueueShutdownMessage(finalMessage);

        try {
            // Drain dijalankan oleh worker yang sama dengan scheduler sehingga tidak
            // ada akses bersamaan ke pendingBatch / rate-limit state.
            executor.execute(this::flushRemainingOnShutdown);
        } catch (RejectedExecutionException ex) {
            logger.warning("[AdminAudit] Tidak dapat menjadwalkan flush shutdown: executor sudah berhenti.");
        }

        executor.shutdown();
        try {
            if (!executor.awaitTermination(SHUTDOWN_AWAIT_SECONDS, TimeUnit.SECONDS)) {
                logger.warning("[AdminAudit] Batas waktu flush shutdown tercapai; menghentikan worker.");
                executor.shutdownNow();
            }
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            executor.shutdownNow();
        }
    }

    public static String jsonEscape(String s) {
        StringBuilder out = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }
}
