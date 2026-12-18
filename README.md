# AdminAudit 1.0.2-beta.1

**Transparent Minecraft admin-command auditing with privacy-conscious filtering.**

AdminAudit is a Paper/Purpur plugin that observes selected player, console, and RCON commands and sends approved audit entries to a Discord webhook. It does not register a chat listener or intentionally read player IP addresses.

> **Beta notice:** automated build and unit tests are not live-server validation. Do not treat command filtering as a complete privacy boundary.

## Highlights

- Hard-denies common chat, private-message, authentication, and credential commands.
- Uses an allowlist for commands selected for auditing.
- Redacts moderation reasons and IP arguments for supported moderation commands.
- Redacts all arguments for selected commands whose arguments may contain free-form text, metadata, display names, NBT, or permission values.
- Supports additional command names through extra-audited-commands.
- Redacts common coordinate forms when coordinate redaction is enabled.
- Uses a bounded asynchronous queue, batched Discord requests, rate-limit backoff, and bounded shutdown flushing.
- Includes a SHA-256 digest of the plugin JAR in the startup status message.

## Privacy and filtering limitations

- Minecraft and plugin command grammars vary. This is a conservative text filter, not a complete parser for every Bukkit/Paper/plugin command tree.
- A command not on the allowlist is not audited. Before adding a command, review its arguments. If any argument might contain private/free-form text, configure full-argument redaction for it.
- Built-in argument redaction may reduce useful detail in audit entries. This is intentional when privacy risk is higher.
- Nested execute commands that are unknown or potentially sensitive are redacted conservatively. Complex syntax may not be fully understood.
- Coordinate redaction covers common textual patterns, not every plugin-specific coordinate representation.
- Events do not reveal every change made directly through another plugin's API. Complete coverage requires plugin-specific integrations.
- Discord outages, rate limits, queue overflow, or server termination can result in missing entries. The queue is in-memory and is not crash-persistent.
- A webhook URL is a secret. Never commit a real webhook URL or share it publicly.

## Requirements

- Java 21
- Paper/Purpur 1.21.10 (the API target used for this build)

Compatibility with other server versions is not guaranteed until tested.

## Build

Run: mvn -B -ntp clean verify

The JAR is written to target/AdminAudit-1.0.2-beta.1.jar.

GitHub Actions builds the exact commit SHA that triggered the workflow, runs Maven verification, and uploads the JAR artifact. Pushing a version tag (for example, v1.0.2-beta.1) triggers the release job, which attaches the verified JAR and marks tags containing a hyphen as pre-releases.

## Install and configure

1. Place the JAR in the server's plugins directory.
2. Start the server once to generate plugins/AdminAudit/config.yml.
3. Stop the server and put the Discord webhook URL in webhook-url.
4. Review the allowlist and redaction settings before enabling the plugin.
5. Restart and inspect the console and audit channel.

Example additional settings:

    extra-audited-commands:
      - customadmin
    redact-arguments-for-commands:
      - customadmin

## Development status

This is a beta candidate. Automated unit tests do not replace integration tests on a real Paper/Purpur server. Report compatibility issues with the exact server build, Java version, and relevant console error (never include the webhook URL).
