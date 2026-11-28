package com.github.jonasmelchior.service.subscriber;

import com.github.jonasmelchior.data.ImsPublicIdentity;
import com.github.jonasmelchior.data.ImsSubscription;
import com.github.jonasmelchior.data.InitialFilterCriterion;
import com.github.jonasmelchior.data.ServerCapabilitySet;
import org.junit.jupiter.api.Test;

import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Checks the IMS and server capability rows of the %dev seed against the provisioning rules. The seed has one row per
 * line, with the columns in the order of its INSERT statements.
 */
class DevSeedTest {
    static final String DOMAIN = "ims.mnc001.mcc001.3gppnetwork.org";
    static final Path SEED = Path.of("src/main/resources/dev-test-subscribers.sql");
    static final Path PROPERTIES = Path.of("src/main/resources/application.properties");

    @Test
    void prodLoadsNoSeed() throws Exception {
        Properties properties = new Properties();
        try (Reader reader = Files.newBufferedReader(PROPERTIES)) {
            properties.load(reader);
        }
        assertEquals("dev-test-subscribers.sql", properties.getProperty("quarkus.hibernate-orm.sql-load-script"));
        assertEquals("no-file", properties.getProperty("%prod.quarkus.hibernate-orm.sql-load-script"));
    }

    @Test
    void seedHasAliceBobAndRouters() throws Exception {
        Map<Long, ImsSubscription> subscriptions = readImsSubscriptions();

        assertEquals(4, subscriptions.size());
        assertIdentities(subscriptions.get(9001L), "001010000000001@" + DOMAIN, "sip:mcdata001@" + DOMAIN);
        assertIdentities(subscriptions.get(9002L), "001010000000002@" + DOMAIN, "sip:mcdata002@" + DOMAIN);
        // router-abc and router-123
        assertIdentities(subscriptions.get(9003L), "001010000000003@" + DOMAIN, "sip:mcdata003@" + DOMAIN);
        assertIdentities(subscriptions.get(9004L), "001010000000004@" + DOMAIN, "sip:mcdata004@" + DOMAIN);
    }

    @Test
    void seedIdentitiesAreCanonicalAndValid() throws Exception {
        for (ImsSubscription ims : readImsSubscriptions().values()) {
            assertEquals(ImsIdentities.canonical(ims.impi), ims.impi);
            for (ImsPublicIdentity identity : ims.publicIdentities) {
                assertEquals(ImsIdentities.canonical(identity.impu), identity.impu);
            }
            assertEquals(1, ims.initialFilterCriteria.size());
            assertDoesNotThrow(() -> ImsIdentities.validate(ims));
        }
    }

    @Test
    void seedHasValidDefaultServerCapabilitySet() throws Exception {
        Map<Long, ServerCapabilitySet> sets = readServerCapabilitySets();

        assertEquals(1, sets.size());
        ServerCapabilitySet set = sets.get(9001L);
        assertEquals("default", set.name);
        assertEquals(List.of("sip:scscf." + DOMAIN), set.serverNames);
        assertDoesNotThrow(() -> ImsIdentities.validate(set));
    }

    static void assertIdentities(ImsSubscription ims, String impi, String impu) {
        assertNotNull(ims);
        assertEquals(impi, ims.impi);
        assertEquals(1, ims.publicIdentities.size());
        assertEquals(impu, ims.publicIdentities.get(0).impu);
        assertFalse(ims.publicIdentities.get(0).barred);
    }

    // One ImsSubscription per ims_subscription_id, built from the rows of the three IMS tables
    static Map<Long, ImsSubscription> readImsSubscriptions() throws Exception {
        Map<Long, ImsSubscription> subscriptions = new TreeMap<>();
        String table = null;
        for (String raw : Files.readAllLines(SEED)) {
            String line = raw.trim();
            if (line.startsWith("INSERT INTO ")) {
                table = line.substring("INSERT INTO ".length()).split("[ (]")[0];
            } else if (line.startsWith("(") && table != null) {
                List<String> values = values(line);
                if (table.equals("ims_subscription")) {
                    // id, impi, registrationState, scscfName, authenticationPending
                    ImsSubscription ims = new ImsSubscription();
                    ims.id = Long.parseLong(values.get(0));
                    ims.impi = values.get(1);
                    ims.registrationState = ImsSubscription.RegistrationState.valueOf(values.get(2));
                    ims.scscfName = values.get(3);
                    ims.authenticationPending = Boolean.parseBoolean(values.get(4));
                    subscriptions.put(ims.id, ims);
                } else if (table.equals("ims_public_identity")) {
                    // ims_subscription_id, position, impu, barred
                    ImsSubscription ims = subscriptions.get(Long.parseLong(values.get(0)));
                    assertEquals(ims.publicIdentities.size(), Integer.parseInt(values.get(1)));
                    ims.publicIdentities.add(new ImsPublicIdentity(values.get(2), Boolean.parseBoolean(values.get(3))));
                } else if (table.equals("ims_initial_filter_criterion")) {
                    // ims_subscription_id, priority, sipMethod, sessionCase, serverName, defaultHandling, includeRegisterRequest
                    ImsSubscription ims = subscriptions.get(Long.parseLong(values.get(0)));
                    Integer sessionCase = null;
                    if (values.get(3) != null) {
                        sessionCase = Integer.valueOf(values.get(3));
                    }
                    ims.initialFilterCriteria.add(new InitialFilterCriterion(Integer.parseInt(values.get(1)), values.get(2),
                            sessionCase, values.get(4), Integer.parseInt(values.get(5)), Boolean.parseBoolean(values.get(6))));
                }
            } else if (line.isEmpty()) {
                table = null;
            }
        }
        return subscriptions;
    }

    // One ServerCapabilitySet per server_capability_set id, with its server names in position order
    static Map<Long, ServerCapabilitySet> readServerCapabilitySets() throws Exception {
        Map<Long, ServerCapabilitySet> sets = new TreeMap<>();
        String table = null;
        for (String raw : Files.readAllLines(SEED)) {
            String line = raw.trim();
            if (line.startsWith("INSERT INTO ")) {
                table = line.substring("INSERT INTO ".length()).split("[ (]")[0];
            } else if (line.startsWith("(") && table != null) {
                List<String> values = values(line);
                if (table.equals("server_capability_set")) {
                    // id, name
                    ServerCapabilitySet set = new ServerCapabilitySet();
                    set.id = Long.parseLong(values.get(0));
                    set.name = values.get(1);
                    sets.put(set.id, set);
                } else if (table.equals("server_capability_set_server_name")) {
                    // server_capability_set_id, position, serverName
                    ServerCapabilitySet set = sets.get(Long.parseLong(values.get(0)));
                    assertEquals(set.serverNames.size(), Integer.parseInt(values.get(1)));
                    set.serverNames.add(values.get(2));
                }
            } else if (line.isEmpty()) {
                table = null;
            }
        }
        return sets;
    }

    // Values of one "(a, 'b', NULL, ...)," row; quotes removed, NULL as null
    static List<String> values(String row) {
        String inner = row.substring(row.indexOf('(') + 1, row.lastIndexOf(')'));
        List<String> values = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean quoted = false;
        boolean wasQuoted = false;
        for (char c : inner.toCharArray()) {
            if (c == '\'') {
                quoted = !quoted;
                wasQuoted = true;
            } else if (c == ',' && !quoted) {
                values.add(value(current.toString(), wasQuoted));
                current.setLength(0);
                wasQuoted = false;
            } else {
                current.append(c);
            }
        }
        values.add(value(current.toString(), wasQuoted));
        return values;
    }

    static String value(String text, boolean wasQuoted) {
        if (wasQuoted) {
            return text.trim();
        } else if (text.trim().equals("NULL")) {
            return null;
        } else {
            return text.trim();
        }
    }
}
