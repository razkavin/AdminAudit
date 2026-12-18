package id.razka.adminaudit;

import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Filter ketat berbasis HARD-DENY terlebih dahulu lalu ALLOWLIST.
 * Perintah dengan argumen yang mungkin berisi teks bebas dapat disamarkan penuh.
 */
public final class AuditFilter {

    // Tidak boleh ditimpa oleh konfigurasi.
    public static final Set<String> HARD_DENY = Set.of(
            "msg", "tell", "w", "whisper", "r", "reply", "m", "pm", "dm",
            "emsg", "etell", "ew", "ewhisper", "er", "ereply", "mail", "email",
            "party", "p", "gc", "teammsg", "tm", "me", "staffchat", "sc", "helpop",
            "say", "broadcast", "bc", "announce", "tellraw", "title", "titleraw", "actionbar",
            "login", "l", "register", "reg", "changepassword", "changepass", "setpassword",
            "password", "passwd", "cp", "unregister", "auth", "authme", "2fa", "totp"
    );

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

    private static final Set<String> WORLD_EDIT_ALLOW = Set.of(
            "set", "replace", "walls", "faces", "outline", "overlay", "naturalize",
            "flora", "forest", "paste", "copy", "cut", "schem", "schematic",
            "undo", "redo", "rotate", "flip", "move", "stack", "expand", "contract",
            "shift", "pos1", "pos2", "hpos1", "hpos2", "wand", "mask", "gmask",
            "limit", "count", "distr", "drain", "fixwater", "fixlava", "removeabove",
            "removebelow", "removenear", "snow", "thaw", "green", "replacenear",
            "biome", "chunk", "regen", "cyl", "hcyl", "sphere", "hsphere",
            "pyramid", "hpyramid", "generate", "g", "brush", "tool", "none",
            "sel", "desel", "deselect"
    );

    private static final Set<String> IP_ARGUMENT_COMMANDS = Set.of("ban-ip", "pardon-ip");
    private static final Set<String> REASON_COMMANDS = Set.of(
            "ban", "tempban", "kick", "mute", "tempmute", "warn"
    );

    // Argumen command ini bisa memuat nama tampilan, prefix/suffix, NBT, atau teks bebas.
    // Nama tindakan tetap dicatat, tetapi seluruh argumen disamarkan.
    private static final Set<String> BUILTIN_REDACT_ARGUMENT_COMMANDS = Set.of(
            "nick", "lp", "luckperms", "perm", "permissions", "pex",
            "scoreboard", "data", "attribute", "tag", "advancement",
            "give", "item", "loot", "bossbar"
    );

    private static final Set<String> COORD_COMMANDS = Set.of(
            "tp", "teleport", "tphere", "bring", "tpo", "tpohere", "setblock",
            "fill", "clone", "summon", "spreadplayers", "place", "forceload",
            "spawnpoint", "setworldspawn", "execute", "structure", "data",
            "pos1", "pos2", "hpos1", "hpos2"
    );

    private static final String COORD_TOKEN =
            "(?:-?\\d+(?:\\.\\d+)?|~(?:-?\\d+(?:\\.\\d+)?)?|\\^(?:-?\\d+(?:\\.\\d+)?)?)";
    private static final Pattern XYZ_PATTERN = Pattern.compile(
            "(?<!\\S)" + COORD_TOKEN + "\\s+" + COORD_TOKEN + "\\s+" + COORD_TOKEN + "(?=\\s|$)"
    );
    private static final Pattern SELECTOR_COORDINATE_PATTERN = Pattern.compile(
            "(?i)([xyz]=)" + COORD_TOKEN + "(?=\\s|,|\\]|$)"
    );
    private static final Pattern COMMA_XYZ_PATTERN = Pattern.compile(
            "(?<![A-Za-z0-9_])" + COORD_TOKEN + "\\s*,\\s*" + COORD_TOKEN
                    + "\\s*,\\s*" + COORD_TOKEN + "(?![A-Za-z0-9_])"
    );

    // Terima satu atau dua slash supaya /execute run //set tidak lolos dari pemeriksaan.
    private static final Pattern EXECUTE_RUN_PATTERN = Pattern.compile(
            "(?i)\\brun\\s+/{0,2}([a-z0-9_:-]+)"
    );

    private final Set<String> effectiveAllow;
    private final Set<String> redactArgumentCommands;
    private final boolean redactCoordinates;

    public AuditFilter(Iterable<String> extraAllowed, boolean redactCoordinates) {
        this(extraAllowed, redactCoordinates, null);
    }

    public AuditFilter(
            Iterable<String> extraAllowed,
            boolean redactCoordinates,
            Iterable<String> extraRedactedArguments
    ) {
        Set<String> merged = new HashSet<>(CORE_ALLOW);
        if (extraAllowed != null) {
            for (String raw : extraAllowed) {
                if (raw == null) continue;
                String normalized = normalizeCommandName(raw);
                if (!normalized.isEmpty() && !HARD_DENY.contains(normalized)) {
                    merged.add(normalized);
                }
            }
        }
        this.effectiveAllow = Collections.unmodifiableSet(merged);

        Set<String> redacted = new HashSet<>(BUILTIN_REDACT_ARGUMENT_COMMANDS);
        if (extraRedactedArguments != null) {
            for (String raw : extraRedactedArguments) {
                if (raw == null) continue;
                String normalized = normalizeCommandName(raw);
                if (!normalized.isEmpty()) redacted.add(normalized);
            }
        }
        // Hard-deny commands stay hard-denied; this set only affects allowed commands.
        this.redactArgumentCommands = Collections.unmodifiableSet(redacted);
        this.redactCoordinates = redactCoordinates;
    }

    public int getMonitoredCommandCount() {
        return effectiveAllow.size() + WORLD_EDIT_ALLOW.size();
    }

    public int getExtraCommandCount() {
        return Math.max(0, effectiveAllow.size() - CORE_ALLOW.size());
    }

    public static String normalizeCommandName(String rawToken) {
        if (rawToken == null) return "";
        String cleaned = rawToken.trim();
        while (cleaned.startsWith("/")) {
            cleaned = cleaned.substring(1);
        }
        int colon = cleaned.indexOf(':');
        if (colon >= 0 && colon + 1 < cleaned.length()) {
            cleaned = cleaned.substring(colon + 1);
        }
        return cleaned.toLowerCase(Locale.ROOT);
    }

    /**
     * Mengembalikan command aman untuk webhook, atau null jika command tidak diaudit.
     * Format nested yang tidak dikenal selalu disamarkan (fail closed).
     */
    public String filterCommand(String rawCommand) {
        if (rawCommand == null) return null;

        String trimmed = rawCommand.trim();
        boolean worldEditSyntax = trimmed.startsWith("//");
        if (trimmed.startsWith("/")) {
            trimmed = trimmed.substring(1).trim();
        }
        if (trimmed.isEmpty()) return null;

        Matcher commandParts = Pattern.compile("\\s+").matcher(trimmed);
        int firstSpace = commandParts.find() ? commandParts.start() : -1;
        String firstToken = (firstSpace >= 0) ? trimmed.substring(0, firstSpace) : trimmed;
        String args = (firstSpace >= 0) ? trimmed.substring(firstSpace) : "";
        String cmdName = normalizeCommandName(firstToken);

        if (HARD_DENY.contains(cmdName)) return null;

        boolean allowed = effectiveAllow.contains(cmdName)
                || (worldEditSyntax && WORLD_EDIT_ALLOW.contains(cmdName));
        if (!allowed) return null;

        if (cmdName.equals("execute") && !args.isEmpty()) {
            Matcher execMatcher = EXECUTE_RUN_PATTERN.matcher(args);
            while (execMatcher.find()) {
                String subCmd = normalizeCommandName(execMatcher.group(1));
                if (HARD_DENY.contains(subCmd) || !effectiveAllow.contains(subCmd)) {
                    args = args.substring(0, execMatcher.start()) + "run [subcommand-redacted]";
                    break;
                }
                if (IP_ARGUMENT_COMMANDS.contains(subCmd)
                        || REASON_COMMANDS.contains(subCmd)
                        || redactArgumentCommands.contains(subCmd)) {
                    args = args.substring(0, execMatcher.start())
                            + "run " + subCmd + " [arguments-redacted]";
                    break;
                }
            }
        }

        if (IP_ARGUMENT_COMMANDS.contains(cmdName) && !args.isBlank()) {
            args = " [IP-argument-redacted]";
        } else if (REASON_COMMANDS.contains(cmdName)) {
            int keepTokens = (cmdName.equals("tempban") || cmdName.equals("tempmute")) ? 2 : 1;
            args = redactTrailingReason(args, keepTokens);
        } else if (redactArgumentCommands.contains(cmdName) && !args.isBlank()) {
            args = " [arguments-redacted]";
        }

        if (redactCoordinates && COORD_COMMANDS.contains(cmdName) && !args.isEmpty()) {
            args = XYZ_PATTERN.matcher(args).replaceAll("[XYZ]");
            args = SELECTOR_COORDINATE_PATTERN.matcher(args).replaceAll("$1[XYZ]");
            args = COMMA_XYZ_PATTERN.matcher(args).replaceAll("[XYZ]");
        }

        return sanitizeForDiscord("/" + cmdName + args, 220);
    }

    private static String redactTrailingReason(String args, int keepTokens) {
        String trimmed = args.trim();
        if (trimmed.isEmpty()) return args;

        String[] tokens = trimmed.split("\\s+");
        if (tokens.length <= keepTokens) return args;

        StringBuilder safe = new StringBuilder();
        for (int i = 0; i < keepTokens; i++) {
            if (i > 0) safe.append(' ');
            safe.append(tokens[i]);
        }
        return " " + safe + " [reason-redacted]";
    }

    public static String sanitizeForDiscord(String input, int maxLen) {
        if (input == null) return "";
        StringBuilder sb = new StringBuilder(Math.min(input.length(), maxLen + 4));
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '`') {
                sb.append('\'');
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
