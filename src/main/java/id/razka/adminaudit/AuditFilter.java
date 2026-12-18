package id.razka.adminaudit;

import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Filter ketat berbasis HARD-DENY terlebih dahulu lalu ALLOWLIST.
 * - Tidak pernah mengizinkan pesan pribadi, chat, atau kredensial (bahkan untuk OP/Console).
 * - Menghapus prefix namespace seperti "minecraft:give" -> "give" untuk mencegah bypass.
 * - Opsional menyamarkan koordinat XYZ agar base rahasia pemain tidak bocor ke channel audit.
 */
public final class AuditFilter {

    // Diblokir PERMANEN sebelum allowlist dicek (tidak bisa ditimpa lewat config.yml).
    public static final Set<String> HARD_DENY = Set.of(
            "msg", "tell", "w", "whisper", "r", "reply", "m", "pm", "dm",
            "emsg", "etell", "ew", "ewhisper", "er", "ereply", "mail", "email",
            "party", "p", "gc", "teammsg", "tm", "me", "staffchat", "sc", "helpop",
            "login", "l", "register", "reg", "changepassword", "cp", "unregister",
            "auth", "2fa", "totp"
    );

    // Perintah inti admin/moderasi/CoreProtect/LuckPerms (selalu aktif, tidak bisa dihapus lewat config).
    public static final Set<String> CORE_ALLOW = Set.of(
            "gamemode", "gm", "gmc", "gms", "gma", "gmsp",
            "give", "item", "i", "loot", "clear", "invsee", "ec", "enderchest",
            "tp", "teleport", "tphere", "bring", "tpo", "tpohere", "spreadplayers",
            "summon", "kill", "effect", "enchant", "xp", "experience",
            "fly", "god", "heal", "feed", "vanish", "v", "speed", "nick",
            "time", "weather", "gamerule", "difficulty", "worldborder",
            "setblock", "fill", "clone", "structure", "place", "forceload",
            "spawnpoint", "setworldspawn", "execute", "data", "attribute",
            "tag", "scoreboard", "advancement", "seed",
            "op", "deop", "lp", "luckperms", "perm", "permissions", "pex",
            "ban", "ban-ip", "tempban", "pardon", "pardon-ip", "unban",
            "kick", "mute", "tempmute", "unmute", "warn", "whitelist",
            "stop", "restart", "reload", "save-off", "plugman",
            "co", "coreprotect", "core"
    );

    // Hanya samarkan triplet angka/relatif pada perintah yang berpotensi membawa koordinat base.
    private static final Set<String> COORD_COMMANDS = Set.of(
            "tp", "teleport", "setblock", "fill", "clone", "summon",
            "spreadplayers", "place", "forceload", "spawnpoint",
            "setworldspawn", "execute", "structure", "data"
    );

    private static final String COORD_TOKEN = "(?:-?\\d+(?:\\.\\d+)?|~-?\\d*(?:\\.\\d+)?|\\^-?\\d*(?:\\.\\d+)?)";
    private static final Pattern XYZ_PATTERN = Pattern.compile(
            "(?<=\\s)" + COORD_TOKEN + "\\s+" + COORD_TOKEN + "\\s+" + COORD_TOKEN + "(?=\\s|$)"
    );
    private static final Pattern EXECUTE_RUN_PATTERN = Pattern.compile(
            "(?i)\\brun\\s+/?([a-z0-9_:-]+)"
    );

    private final Set<String> effectiveAllow;
    private final boolean redactCoordinates;

    public AuditFilter(Iterable<String> extraAllowed, boolean redactCoordinates) {
        Set<String> merged = new HashSet<>(CORE_ALLOW);
        if (extraAllowed != null) {
            for (String raw : extraAllowed) {
                if (raw == null) continue;
                String normalized = normalizeCommandName(raw.trim());
                if (!normalized.isEmpty() && !HARD_DENY.contains(normalized)) {
                    merged.add(normalized);
                }
            }
        }
        this.effectiveAllow = Collections.unmodifiableSet(merged);
        this.redactCoordinates = redactCoordinates;
    }

    public int getMonitoredCommandCount() {
        return effectiveAllow.size();
    }

    public int getExtraCommandCount() {
        return Math.max(0, effectiveAllow.size() - CORE_ALLOW.size());
    }

    public static String normalizeCommandName(String rawToken) {
        String cleaned = rawToken;
        if (cleaned.startsWith("/")) {
            cleaned = cleaned.substring(1);
        }
        int colon = cleaned.indexOf(':');
        if (colon >= 0 && colon + 1 < cleaned.length()) {
            cleaned = cleaned.substring(colon + 1);
        }
        return cleaned.toLowerCase(Locale.ROOT);
    }

    /**
     * Mengembalikan string perintah yang sudah aman untuk dikirim ke webhook,
     * atau null jika perintah tidak perlu dicatat / termasuk hard-deny.
     */
    public String filterCommand(String rawCommand) {
        if (rawCommand == null) return null;
        String trimmed = rawCommand.trim();
        if (trimmed.startsWith("/")) {
            trimmed = trimmed.substring(1).trim();
        }
        if (trimmed.isEmpty()) return null;

        int firstSpace = trimmed.indexOf(' ');
        String firstToken = (firstSpace >= 0) ? trimmed.substring(0, firstSpace) : trimmed;
        String args = (firstSpace >= 0) ? trimmed.substring(firstSpace) : "";
        String cmdName = normalizeCommandName(firstToken);

        // 1) HARD-DENY selalu menang (tidak peduli pengirim atau namespace).
        if (HARD_DENY.contains(cmdName)) {
            return null;
        }
        // 2) ALLOWLIST ketat — selain perintah yang dipantau, tidak pernah dikirim keluar server.
        if (!effectiveAllow.contains(cmdName)) {
            return null;
        }

        // 3) Cegah kebocoran pesan pribadi lewat "/execute ... run msg ..." (termasuk nested execute).
        if (cmdName.equals("execute") && !args.isEmpty()) {
            Matcher execMatcher = EXECUTE_RUN_PATTERN.matcher(args);
            while (execMatcher.find()) {
                String subCmd = normalizeCommandName(execMatcher.group(1));
                if (HARD_DENY.contains(subCmd)) {
                    args = args.substring(0, execMatcher.start()) + "run [private-cmd-redacted]";
                    break;
                }
            }
        }

        // 4) Samarkan triplet koordinat X Y Z pada perintah posisi/blok agar base rahasia tetap aman.
        if (redactCoordinates && COORD_COMMANDS.contains(cmdName) && !args.isEmpty()) {
            args = XYZ_PATTERN.matcher(args).replaceAll("[XYZ]");
        }

        String normalized = "/" + cmdName + args;
        return sanitizeForDiscord(normalized, 220);
    }

    public static String sanitizeForDiscord(String input, int maxLen) {
        if (input == null) return "";
        StringBuilder sb = new StringBuilder(Math.min(input.length(), maxLen + 4));
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '`') {
                sb.append('\''); // cegah breakout dari Markdown code block
            } else if (c < 32 || c == 127) {
                sb.append(' ');
            } else {
                sb.append(c);
            }
            if (sb.length() >= maxLen) {
                sb.append("...");
                break;
            }
        }
        return sb.toString().trim();
    }
}
