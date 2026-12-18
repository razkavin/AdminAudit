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
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pengirim Webhook Discord asynchronous + bounded queue + batching + backoff HTTP 429.
 * - Tanpa library eksternal (murni JDK 21 java.net.http.HttpClient).
 * - Tidak pernah memblokir main thread server (offer() non-blocking).
 * - Tidak pernah mencetak URL webhook ke log konsol.
 */
public final class WebhookDispatcher {

    private static final int QUEUE_CAPACITY = 512;
    private static final int MAX_LINES_PER_BATCH = 15;
    private static final int MAX_BODY_CHARS = 1850; // di bawah batas 2000 char Discord
    private static final Set<String> ALLOWED_HOSTS = Set.of(
            "discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"
    );
    private static final Pattern RETRY_AFTER_JSON = Pattern.compile("\"retry_after\"\\s*:\\s*(\\d+(?:\\.\\d+)?)");

    private final URI webhookUri;
    private final HttpClient httpClient;
    private final ArrayBlockingQueue<String> queue = new ArrayBlockingQueue<>(QUEUE_CAPACITY);
    private final AtomicInteger droppedCount = new AtomicInteger(0);
    private final ScheduledExecutorService executor;
    private final Logger logger;
    private final int flushIntervalSeconds;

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
            if (path == null || !path.startsWith("/api/webhooks/")) return null;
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

    private void flushSafe() {
        try {
            flushInternal(false);
        } catch (Throwable t) {
            throttledWarn("Gagal memproses batch webhook: " + t.getClass().getSimpleName());
        }
    }

    private void flushInternal(boolean shuttingDown) {
        if (!isConfigured()) return;

        // Hormati rate-limit 429 sebelum mengirim batch baru.
        if (pendingBatch != null) {
            if (!shuttingDown && System.currentTimeMillis() < nextAllowedPostMs) {
                return;
            }
            if (!postJson(pendingBatch, shuttingDown ? 2 : 6)) {
                return;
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

        if (lines.isEmpty()) return;

        String body = "```\n" + String.join("\n", lines) + "\n```";
        String payload = "{\"content\":\"" + jsonEscape(body) + "\",\"allowed_mentions\":{\"parse\":[]}}";

        if (!postJson(payload, shuttingDown ? 2 : 6)) {
            pendingBatch = payload;
        }
    }

    private boolean postJson(String payload, int timeoutSeconds) {
        try {
            HttpRequest request = HttpRequest.newBuilder(webhookUri)
                    .timeout(Duration.ofSeconds(timeoutSeconds))
                    .header("Content-Type", "application/json; charset=utf-8")
                    .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = response.statusCode();
            if (code >= 200 && code < 300) {
                return true;
            }
            if (code == 429) {
                long waitMs = parseRetryAfterMs(response);
                nextAllowedPostMs = System.currentTimeMillis() + waitMs;
                throttledWarn("Discord webhook kena rate-limit (429), tahan " + (waitMs / 1000.0) + " detik.");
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
            Matcher m = RETRY_AFTER_JSON.matcher(body);
            if (m.find()) {
                try {
                    return clampDelayMs(Double.parseDouble(m.group(1)));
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

    public void shutdownAndFlush(String finalMessage) {
        if (!isConfigured()) {
            executor.shutdownNow();
            return;
        }
        enqueue(finalMessage);
        executor.shutdown();
        try {
            // Kirim sisa antrean cepat agar shutdown server tidak tertahan bila Discord sedang gangguan.
            flushInternal(true);
            if (!queue.isEmpty() && pendingBatch == null) {
                flushInternal(true);
            }
            executor.awaitTermination(2, TimeUnit.SECONDS);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        } finally {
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
