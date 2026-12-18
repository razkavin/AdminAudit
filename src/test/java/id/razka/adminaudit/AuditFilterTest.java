package id.razka.adminaudit;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AuditFilterTest {

    @Test
    void hardDeniedCommandsCannotBeEnabledThroughConfig() {
        AuditFilter filter = new AuditFilter(List.of("say", "tellraw", "msg", "password"), true);

        assertNull(filter.filterCommand("/say server restart"));
        assertNull(filter.filterCommand("/tellraw @a {\"text\":\"secret\"}"));
        assertNull(filter.filterCommand("/minecraft:msg player secret"));
        assertNull(filter.filterCommand("/password my-secret"));
    }

    @Test
    void nestedMessageCommandIsRedactedInsideExecute() {
        AuditFilter filter = new AuditFilter(List.of(), true);

        String result = filter.filterCommand(
                "/execute as @a run minecraft:tellraw @s {\"text\":\"private message\"}"
        );

        assertNotNull(result);
        assertTrue(result.contains("[subcommand-redacted]"));
        assertFalse(result.contains("private message"));
        assertFalse(result.contains("tellraw"));
    }

    @Test
    void unknownNestedCommandIsRedacted() {
        AuditFilter filter = new AuditFilter(List.of(), true);

        String result = filter.filterCommand("/execute as @a run customsecret password=abc");

        assertNotNull(result);
        assertTrue(result.contains("[subcommand-redacted]"));
        assertFalse(result.contains("customsecret"));
        assertFalse(result.contains("password=abc"));
    }

    @Test
    void nestedExecuteIsCheckedRecursively() {
        AuditFilter filter = new AuditFilter(List.of(), true);

        String result = filter.filterCommand(
                "/execute as @a run execute as @s run say private words"
        );

        assertNotNull(result);
        assertTrue(result.contains("[subcommand-redacted]"));
        assertFalse(result.contains("private words"));
    }

    @Test
    void moderationReasonsAndIpArgumentsAreRedacted() {
        AuditFilter filter = new AuditFilter(List.of(), true);

        String kick = filter.filterCommand("/kick player private chat excerpt");
        String tempban = filter.filterCommand("/tempban player 1d private reason");
        String banIp = filter.filterCommand("/ban-ip 203.0.113.10");

        assertNotNull(kick);
        assertTrue(kick.contains("player"));
        assertTrue(kick.contains("[reason-redacted]"));
        assertFalse(kick.contains("private chat excerpt"));

        assertNotNull(tempban);
        assertTrue(tempban.contains("player 1d"));
        assertTrue(tempban.contains("[reason-redacted]"));
        assertFalse(tempban.contains("private reason"));

        assertNotNull(banIp);
        assertTrue(banIp.contains("[IP-argument-redacted]"));
        assertFalse(banIp.contains("203.0.113.10"));
    }

    @Test
    void nestedModerationCommandArgumentsAreRedacted() {
        AuditFilter filter = new AuditFilter(List.of(), true);

        String result = filter.filterCommand("/execute as @a run kick player private reason");

        assertNotNull(result);
        assertTrue(result.contains("[arguments-redacted]"));
        assertFalse(result.contains("private reason"));
    }

    @Test
    void coordinateTripletsAndSelectorCoordinatesAreRedacted() {
        AuditFilter filter = new AuditFilter(List.of(), true);

        String tp = filter.filterCommand("/tp @s 120 64 -30");
        String selector = filter.filterCommand("/tp @e[x=120,y=64,z=-30] @s");

        assertNotNull(tp);
        assertTrue(tp.contains("[XYZ]"));
        assertFalse(tp.contains("120"));
        assertFalse(tp.contains("-30"));

        assertNotNull(selector);
        assertTrue(selector.contains("x=[XYZ]"));
        assertTrue(selector.contains("y=[XYZ]"));
        assertTrue(selector.contains("z=[XYZ]"));
        assertFalse(selector.contains("120"));
        assertFalse(selector.contains("-30"));
    }

    @Test
    void worldEditDoubleSlashCommandsAreAuditedAndCommaCoordinatesAreRedacted() {
        AuditFilter filter = new AuditFilter(List.of(), true);

        String set = filter.filterCommand("//set stone");
        String pos1 = filter.filterCommand("//pos1 120,64,-30");

        assertNotNull(set);
        assertTrue(set.startsWith("/set"));
        assertNotNull(pos1);
        assertTrue(pos1.contains("[XYZ]"));
        assertFalse(pos1.contains("120"));
        assertFalse(pos1.contains("-30"));
    }

    @Test
    void ordinaryCommandsAndExplicitExtraCommandsRemainAudited() {
        AuditFilter filter = new AuditFilter(List.of("customaudit"), true);

        assertNotNull(filter.filterCommand("/gamemode creative"));
        assertNotNull(filter.filterCommand("/customaudit inspect"));
        assertNull(filter.filterCommand("/unmonitoredcommand argument"));
    }

    @Test
    void coordinateRedactionCanBeDisabled() {
        AuditFilter filter = new AuditFilter(List.of(), false);

        String result = filter.filterCommand("/tp @s 120 64 -30");

        assertNotNull(result);
        assertTrue(result.contains("120 64 -30"));
        assertFalse(result.contains("[XYZ]"));
    }

    @Test
    void normalizationHandlesNamespacesAndDoubleSlashPrefixes() {
        assertEquals("give", AuditFilter.normalizeCommandName("/minecraft:give"));
        assertEquals("set", AuditFilter.normalizeCommandName("//set"));
    }

    @Test
    void freeFormArgumentsAreRedactedForRiskyBuiltInCommands() {
        AuditFilter filter = new AuditFilter(List.of(), true);

        for (String command : List.of(
                "/nick Razka private display",
                "/lp user Razka meta setprefix [Owner] secret",
                "/scoreboard objectives add secret dummy {\"text\":\"private\"}",
                "/give Razka diamond_sword{display:{Name:\"secret\"}}"
        )) {
            String result = filter.filterCommand(command);
            assertNotNull(result, command);
            assertTrue(result.contains("[arguments-redacted]"), result);
            assertFalse(result.contains("secret"), result);
        }
    }

    @Test
    void configuredSensitiveArgumentCommandsAreRedacted() {
        AuditFilter filter = new AuditFilter(List.of("customaudit"), true, List.of("customaudit"));

        String result = filter.filterCommand("/customaudit player private-value");

        assertNotNull(result);
        assertTrue(result.contains("[arguments-redacted]"));
        assertFalse(result.contains("private-value"));
    }

    @Test
    void executeDoesNotLeakArgumentsOfSensitiveAllowedCommands() {
        AuditFilter filter = new AuditFilter(List.of(), true);

        String result = filter.filterCommand("/execute as @a run lp user Razka meta setprefix Secret");

        assertNotNull(result);
        assertTrue(result.contains("[arguments-redacted]"));
        assertFalse(result.contains("Secret"));
    }

    @Test
    void tabSeparatedCommandIsParsedConservatively() {
        AuditFilter filter = new AuditFilter(List.of(), true);

        assertNull(filter.filterCommand("/say\\tprivate message"));
        String result = filter.filterCommand("/nick\\tprivate display");
        assertNotNull(result);
        assertTrue(result.contains("[arguments-redacted]"));
        assertFalse(result.contains("private display"));
    }

}
