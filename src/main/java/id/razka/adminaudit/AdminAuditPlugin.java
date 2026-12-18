package id.razka.adminaudit;

import org.bukkit.GameMode;
import org.bukkit.command.BlockCommandSender;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerGameModeChangeEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.server.RemoteServerCommandEvent;
import org.bukkit.event.server.ServerCommandEvent;
import org.bukkit.plugin.java.JavaPlugin;

import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import java.util.List;

/**
 * AdminAudit — Plugin audit transparansi admin ke Discord Webhook.
 * Sengaja TIDAK mengimpor/mendaftarkan listener chat pemain dan TIDAK membaca IP address.
 */
public final class AdminAuditPlugin extends JavaPlugin implements Listener {

    private static final DateTimeFormatter TS_FORMAT = DateTimeFormatter
            .ofPattern("HH:mm:ss")
            .withZone(ZoneId.of("Asia/Jakarta"));

    private WebhookDispatcher dispatcher;
    private AuditFilter filter;
    private String serverName;
    private boolean logOpJoin;
    private boolean logGameModeChanges;

    @Override
    public void onEnable() {
        saveDefaultConfig();

        String webhookUrl = getConfig().getString("webhook-url", "");
        this.serverName = AuditFilter.sanitizeForDiscord(getConfig().getString("server-name", "MC-Server"), 32);
        int flushInterval = getConfig().getInt("flush-interval-seconds", 4);
        boolean redactCoords = getConfig().getBoolean("redact-coordinates", true);
        this.logOpJoin = getConfig().getBoolean("log-op-join", true);
        this.logGameModeChanges = getConfig().getBoolean("log-gamemode-changes", true);
        List<String> extraCmds = getConfig().getStringList("extra-audited-commands");
        List<String> redactArgumentCmds = getConfig().getStringList("redact-arguments-for-commands");

        this.filter = new AuditFilter(extraCmds, redactCoords, redactArgumentCmds);
        this.dispatcher = new WebhookDispatcher(webhookUrl, flushInterval, getLogger());

        if (!dispatcher.isConfigured()) {
            getLogger().warning("Webhook URL belum diisi atau tidak valid di plugins/AdminAudit/config.yml. Audit tidak dikirim.");
            return;
        }

        getServer().getPluginManager().registerEvents(this, this);
        dispatcher.start();

        String jarHash = computeOwnJarSha256();
        String startupNotice = formatLine(
                "STATUS",
                "AdminAudit aktif di " + serverName
                        + " | SHA256=" + jarHash
                        + " | CmdDipantau=" + filter.getMonitoredCommandCount()
                        + " (+" + filter.getExtraCommandCount() + " extra)"
                        + " | Chat/PM/IP=BLOCKED"
                        + " | RedactXYZ=" + (redactCoords ? "ON" : "OFF")
        );
        dispatcher.enqueue(startupNotice);
        getLogger().info("AdminAudit aktif (SHA256: " + jarHash + "). Chat/PM/IP tidak direkam.");
    }

    @Override
    public void onDisable() {
        if (dispatcher != null) {
            String stopNotice = formatLine("STATUS", "AdminAudit berhenti / server shutdown (" + serverName + ")");
            dispatcher.shutdownAndFlush(stopNotice);
        }
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = false)
    public void onPlayerCommand(PlayerCommandPreprocessEvent event) {
        String safeCmd = filter.filterCommand(event.getMessage());
        if (safeCmd == null) return;

        Player p = event.getPlayer();
        String roleTag = p.isOp() ? "OP" : "PLY";
        String cancelTag = event.isCancelled() ? " [BLOCKED]" : "";
        dispatcher.enqueue(formatLine(roleTag, p.getName() + ": " + safeCmd + cancelTag));
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = false)
    public void onServerCommand(ServerCommandEvent event) {
        String safeCmd = filter.filterCommand(event.getCommand());
        if (safeCmd == null) return;

        CommandSender sender = event.getSender();
        String sourceTag;
        if (event instanceof RemoteServerCommandEvent) {
            sourceTag = "RCON";
        } else if (sender instanceof ConsoleCommandSender) {
            sourceTag = "CONSOLE";
        } else if (sender instanceof BlockCommandSender) {
            sourceTag = "CMDBLK";
        } else {
            sourceTag = "SYS";
        }
        String cancelTag = event.isCancelled() ? " [BLOCKED]" : "";
        dispatcher.enqueue(formatLine(sourceTag, safeCmd + cancelTag));
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onGameModeChange(PlayerGameModeChangeEvent event) {
        if (!logGameModeChanges) return;
        Player p = event.getPlayer();
        GameMode oldMode = p.getGameMode();
        GameMode newMode = event.getNewGameMode();
        if (oldMode == newMode) return;
        dispatcher.enqueue(formatLine("GM", p.getName() + ": " + oldMode.name() + " -> " + newMode.name()));
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onOpJoin(PlayerJoinEvent event) {
        if (!logOpJoin) return;
        Player p = event.getPlayer();
        if (p.isOp()) {
            // Sengaja tidak menyertakan alamat IP pemain.
            dispatcher.enqueue(formatLine("OP-JOIN", p.getName() + " bergabung (status OP aktif)"));
        }
    }

    private String formatLine(String tag, String message) {
        return "[" + TS_FORMAT.format(Instant.now()) + "][" + tag + "] " + message;
    }

    private String computeOwnJarSha256() {
        try {
            File jarFile = getFile();
            if (jarFile == null || !jarFile.isFile()) return "unknown";
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (InputStream is = Files.newInputStream(jarFile.toPath())) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = is.read(buf)) != -1) {
                    md.update(buf, 0, n);
                }
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (Exception ex) {
            return "error";
        }
    }
}
