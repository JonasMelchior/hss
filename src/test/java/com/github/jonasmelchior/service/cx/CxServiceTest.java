package com.github.jonasmelchior.service.cx;

import com.github.jonasmelchior.data.APNProfile;
import com.github.jonasmelchior.data.ImsPublicIdentity;
import com.github.jonasmelchior.data.ImsSubscription;
import com.github.jonasmelchior.data.ImsSubscription.RegistrationState;
import com.github.jonasmelchior.data.InitialFilterCriterion;
import com.github.jonasmelchior.data.ServerCapabilitySet;
import com.github.jonasmelchior.data.Subscriber;
import com.github.jonasmelchior.service.subscriber.AuthenticationVectorService;
import com.github.jonasmelchior.service.subscriber.ImsIdentities;
import com.github.jonasmelchior.service.subscriber.SubscriberService;
import org.apache.commons.codec.binary.Hex;
import org.jdiameter.api.Avp;
import org.jdiameter.api.AvpSet;
import org.jdiameter.api.Message;
import org.jdiameter.api.cxdx.ServerCxDxSession;
import org.jdiameter.api.cxdx.events.JLocationInfoAnswer;
import org.jdiameter.api.cxdx.events.JMultimediaAuthAnswer;
import org.jdiameter.api.cxdx.events.JServerAssignmentAnswer;
import org.jdiameter.api.cxdx.events.JUserAuthorizationAnswer;
import org.jdiameter.client.api.IMessage;
import org.jdiameter.client.impl.parser.MessageParser;
import org.jdiameter.common.impl.app.cxdx.JLocationInfoRequestImpl;
import org.jdiameter.common.impl.app.cxdx.JMultimediaAuthRequestImpl;
import org.jdiameter.common.impl.app.cxdx.JServerAssignmentRequestImpl;
import org.jdiameter.common.impl.app.cxdx.JUserAuthorizationRequestImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import threegpp.milenage.Milenage;
import threegpp.milenage.MilenageResult;
import threegpp.milenage.biginteger.BigIntegerBuffer;
import threegpp.milenage.biginteger.BigIntegerBufferFactory;
import threegpp.milenage.cipher.Ciphers;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;

class CxServiceTest {
    static final String DOMAIN = "ims.mnc001.mcc001.3gppnetwork.org";
    static final String ALICE_IMPI = "001010000000001@" + DOMAIN;
    static final String ALICE_IMPU = "sip:mcdata001@" + DOMAIN;
    static final String ALICE_K = "465B5CE8B199B49FAA5F0A2EE238A6BC";
    static final String ALICE_OPC = "E8ED289DEBA952E4283B54E88E6183CA";
    static final String BOB_IMPI = "001010000000002@" + DOMAIN;
    static final String BOB_IMPU = "sip:mcdata002@" + DOMAIN;
    static final String SCSCF = "sip:scscf." + DOMAIN;
    static final String OTHER_SCSCF = "sip:scscf2." + DOMAIN;
    static final String CCF = "aaa://ccf." + DOMAIN;
    static final byte[] RAND = hex("23553cbe9637a89d218ae64dae47bf35");
    static final long INITIAL_SQN = (100L << 5) | 3;

    static final int UAR = 300;
    static final int SAR = 301;
    static final int LIR = 302;
    static final int MAR = 303;
    static final long CX = 16777216;
    static final long V3GPP = 10415;

    CxService cxService;
    ImsSubscriberService subscriberService;
    Subscriber alice;
    Subscriber bob;
    List<Message> answers;

    @BeforeEach
    void setUp() {
        alice = subscriber("001010000000001", ALICE_K, ALICE_OPC, ALICE_IMPI, ALICE_IMPU);
        bob = subscriber("001010000000002", "0396EB317B6D1C36F19C1C84CD6FFD16", "C5D2E1C1A54A1A3EC8C9D79E1B3A0B51", BOB_IMPI, BOB_IMPU);
        cxService = new CxService();
        subscriberService = new ImsSubscriberService(List.of(alice, bob));
        subscriberService.defaultSet = capabilitySet("default", SCSCF);
        cxService.subscriberService = subscriberService;
        cxService.authenticationVectorService = new AuthenticationVectorService(1L << 28);
        cxService.primaryChargingCollectionFunction = CCF;
        answers = new ArrayList<>();
    }

    // --- UAR ---

    @Test
    void uarWithoutAuthorizationTypeIsRegistrationAndGivesFirstRegistration() throws Exception {
        Message answer = uar(ALICE_IMPI, ALICE_IMPU + ";user=phone", null);

        assertExperimental(2001, answer);
        Avp capabilities = answer.getAvps().getAvp(603, V3GPP);
        assertNotNull(capabilities);
        assertFlags(capabilities, true, true);
        assertEquals(List.of(SCSCF), serverNames(answer));
        assertFlags(capabilities.getGrouped().getAvp(602, V3GPP), true, true);
        assertNull(answer.getAvps().getAvp(602, V3GPP));
    }

    @Test
    void uarRegistrationWithStoredNameGivesSubsequentRegistration() throws Exception {
        alice.ims.scscfName = SCSCF;
        alice.ims.registrationState = RegistrationState.REGISTERED;

        Message answer = uar(ALICE_IMPI, ALICE_IMPU, 0);

        assertExperimental(2002, answer);
        assertEquals(SCSCF, answer.getAvps().getAvp(602, V3GPP).getUTF8String());
        assertNull(answer.getAvps().getAvp(603, V3GPP));
    }

    @Test
    void uarRegistrationWhileAuthenticationPendingGivesSubsequentRegistration() throws Exception {
        alice.ims.scscfName = SCSCF;
        alice.ims.authenticationPending = true;

        Message answer = uar(ALICE_IMPI, ALICE_IMPU, 0);

        assertExperimental(2002, answer);
        assertEquals(SCSCF, answer.getAvps().getAvp(602, V3GPP).getUTF8String());
    }

    @Test
    void uarWithImpuOfNoSubscriberGivesUserUnknown() throws Exception {
        Message answer = uar(ALICE_IMPI, "sip:open5gs-prime-001010000000001@" + DOMAIN, null);

        assertExperimental(5001, answer);
    }

    @Test
    void uarWithUnknownImpiGivesUserUnknown() throws Exception {
        Message answer = uar("001010000000009@" + DOMAIN, BOB_IMPU, null);

        assertExperimental(5001, answer);
    }

    @Test
    void uarWithImpuOfOtherSubscriberGivesIdentitiesDontMatch() throws Exception {
        Message answer = uar(ALICE_IMPI, BOB_IMPU, null);

        assertExperimental(5002, answer);
    }

    @Test
    void uarWithAllImpusBarredGivesAuthorizationRejected() throws Exception {
        alice.ims.publicIdentities.get(0).barred = true;

        Message answer = uar(ALICE_IMPI, ALICE_IMPU, null);

        assertResult(5003, answer);
    }

    @Test
    void uarDeRegistrationOfRegisteredUserGivesSuccessAndServerName() throws Exception {
        alice.ims.scscfName = SCSCF;
        alice.ims.registrationState = RegistrationState.REGISTERED;

        Message answer = uar(ALICE_IMPI, ALICE_IMPU, 1);

        assertResult(2001, answer);
        assertEquals(SCSCF, answer.getAvps().getAvp(602, V3GPP).getUTF8String());
    }

    @Test
    void uarDeRegistrationOfNotRegisteredUserGivesIdentityNotRegistered() throws Exception {
        Message answer = uar(ALICE_IMPI, ALICE_IMPU, 1);

        assertExperimental(5003, answer);
    }

    @Test
    void uarRegistrationAndCapabilitiesGivesCapabilitiesWithoutStoredName() throws Exception {
        alice.ims.scscfName = OTHER_SCSCF;
        alice.ims.registrationState = RegistrationState.REGISTERED;

        Message answer = uar(ALICE_IMPI, ALICE_IMPU, 2);

        assertResult(2001, answer);
        assertEquals(List.of(SCSCF), serverNames(answer));
        assertNull(answer.getAvps().getAvp(602, V3GPP));
    }

    // --- Server-Capabilities ---

    @Test
    void ownSetWinsOverDefaultInFirstRegistration() throws Exception {
        alice.ims.serverCapabilities = capabilitySet("alice", OTHER_SCSCF);

        Message answer = uar(ALICE_IMPI, ALICE_IMPU, 0);

        assertExperimental(2001, answer);
        assertEquals(List.of(OTHER_SCSCF), serverNames(answer));
    }

    @Test
    void ownSetWinsOverDefaultInRegistrationAndCapabilities() throws Exception {
        alice.ims.serverCapabilities = capabilitySet("alice", OTHER_SCSCF);

        Message answer = uar(ALICE_IMPI, ALICE_IMPU, 2);

        assertResult(2001, answer);
        assertEquals(List.of(OTHER_SCSCF), serverNames(answer));
    }

    @Test
    void ownSetWinsOverDefaultInUnregisteredService() throws Exception {
        alice.ims.serverCapabilities = capabilitySet("alice", OTHER_SCSCF);

        Message answer = lir(ALICE_IMPU, true);

        assertExperimental(2003, answer);
        assertEquals(List.of(OTHER_SCSCF), serverNames(answer));
    }

    @Test
    void twoServerNamesStayInOrderWithoutCapabilities() throws Exception {
        alice.ims.serverCapabilities = capabilitySet("alice", OTHER_SCSCF, SCSCF);

        Message answer = uar(ALICE_IMPI, ALICE_IMPU, 0);

        assertEquals(List.of(OTHER_SCSCF, SCSCF), serverNames(answer));
        AvpSet capabilities = answer.getAvps().getAvp(603, V3GPP).getGrouped();
        assertEquals(2, capabilities.size());
        assertNull(capabilities.getAvp(604, V3GPP)); // Mandatory-Capability
        assertNull(capabilities.getAvp(605, V3GPP)); // Optional-Capability
    }

    @Test
    void withoutOwnOrDefaultSetServerCapabilitiesIsOmitted() throws Exception {
        subscriberService.defaultSet = null;

        Message first = uar(ALICE_IMPI, ALICE_IMPU, 0);
        Message capabilities = uar(ALICE_IMPI, ALICE_IMPU, 2);
        Message unregistered = lir(ALICE_IMPU, true);

        assertExperimental(2001, first);
        assertNull(first.getAvps().getAvp(603, V3GPP));
        assertResult(2001, capabilities);
        assertNull(capabilities.getAvps().getAvp(603, V3GPP));
        assertExperimental(2003, unregistered);
        assertNull(unregistered.getAvps().getAvp(603, V3GPP));
    }

    @Test
    void invalidServerNameGivesUnableToComply() throws Exception {
        alice.ims.serverCapabilities = capabilitySet("alice", SCSCF, "scscf2." + DOMAIN);

        Message first = uar(ALICE_IMPI, ALICE_IMPU, 0);
        Message unregistered = lir(ALICE_IMPU, true);

        for (Message answer : List.of(first, unregistered)) {
            assertResult(5012, answer);
            assertNull(answer.getAvps().getAvp(603, V3GPP));
            assertNull(answer.getAvps().getAvp(602, V3GPP));
        }
    }

    @Test
    void blankServerNameInDefaultSetGivesUnableToComply() throws Exception {
        subscriberService.defaultSet = capabilitySet("default", " ");

        Message answer = uar(ALICE_IMPI, ALICE_IMPU, 2);

        assertResult(5012, answer);
        assertNull(answer.getAvps().getAvp(603, V3GPP));
    }

    @Test
    void answersCarryNoStateMaintainedAndOneVendorSpecificApplicationId() throws Exception {
        Message answer = uar(ALICE_IMPI, ALICE_IMPU, null);

        Avp authSessionState = answer.getAvps().getAvp(277);
        assertEquals(1, authSessionState.getInteger32());
        assertFlags(authSessionState, true, false);
        assertEquals(1, answer.getAvps().getAvps(260).size());
        AvpSet vsai = answer.getAvps().getAvp(260).getGrouped();
        assertEquals(10415, vsai.getAvp(266).getUnsigned32());
        assertEquals(CX, vsai.getAvp(258).getUnsigned32());
        assertNull(answer.getAvps().getAvp(291)); // Authorization-Lifetime
        assertNull(answer.getAvps().getAvp(27)); // Session-Timeout
    }

    @Test
    void lirWithoutPublicIdentityGivesMissingAvp() throws Exception {
        IMessage request = request(LIR, avps -> {
        });
        cxService.doLocationInformationRequest(session(), new JLocationInfoRequestImpl(request));

        Message answer = lastAnswer();
        assertResult(5005, answer);
        assertNotNull(answer.getAvps().getAvp(279).getGrouped().getAvp(601, V3GPP));
    }

    @Test
    void sarWithoutServerAssignmentTypeGivesMissingAvpWithEnumeratedExample() throws Exception {
        IMessage request = request(SAR, avps -> {
            avps.addAvp(1, ALICE_IMPI, true, false, false);
            avps.addAvp(601, ALICE_IMPU, V3GPP, true, false, false);
            avps.addAvp(602, SCSCF, V3GPP, true, false, false);
        });
        cxService.doServerAssignmentRequest(session(), new JServerAssignmentRequestImpl(request));

        Message answer = lastAnswer();
        assertResult(5005, answer);
        assertArrayEquals(new byte[4], answer.getAvps().getAvp(279).getGrouped().getAvp(614, V3GPP).getOctetString());
    }

    // --- MAR ---

    @Test
    void marStoresServerNameAndReturnsImsAkaVector() throws Exception {
        Message answer = mar(ALICE_IMPI, ALICE_IMPU, SCSCF, "Digest-AKAv1-MD5", null);

        assertResult(2001, answer);
        AvpSet avps = answer.getAvps();
        assertEquals(ALICE_IMPI, avps.getAvp(1).getUTF8String());
        assertFlags(avps.getAvp(1), true, false);
        assertEquals(ALICE_IMPU, avps.getAvp(601, V3GPP).getUTF8String());
        assertFlags(avps.getAvp(601, V3GPP), true, true);
        assertEquals(1, avps.getAvp(607, V3GPP).getUnsigned32());
        assertEquals(1, avps.getAvps(612, V3GPP).size());
        Avp item = avps.getAvp(612, V3GPP);
        assertFlags(item, true, true);
        AvpSet vector = item.getGrouped();
        assertEquals("Digest-AKAv1-MD5", vector.getAvp(608, V3GPP).getUTF8String());
        byte[] authenticate = vector.getAvp(609, V3GPP).getOctetString();
        assertEquals(32, authenticate.length);
        assertEquals(8, vector.getAvp(610, V3GPP).getOctetString().length);
        assertEquals(16, vector.getAvp(625, V3GPP).getOctetString().length);
        assertEquals(16, vector.getAvp(626, V3GPP).getOctetString().length);
        for (Avp avp : vector) {
            assertFlags(avp, true, true);
        }
        // AMF separation bit cleared for IMS (AMF is octets 6-7 of AUTN)
        assertEquals(0, authenticate[16 + 6] & 0x80);

        assertEquals(SCSCF, alice.ims.scscfName);
        assertTrue(alice.ims.authenticationPending);
        assertEquals(RegistrationState.NOT_REGISTERED, alice.ims.registrationState);
        assertEquals((101L << 5) | 4, alice.getSqn());
    }

    @Test
    void marOverwritesDifferentServerName() throws Exception {
        alice.ims.scscfName = OTHER_SCSCF;

        Message answer = mar(ALICE_IMPI, ALICE_IMPU, SCSCF, "Digest-AKAv1-MD5", null);

        assertResult(2001, answer);
        assertEquals(SCSCF, alice.ims.scscfName);
    }

    @Test
    void marWithOtherSchemeGivesAuthSchemeNotSupported() throws Exception {
        Message answer = mar(ALICE_IMPI, ALICE_IMPU, SCSCF, "Unknown", null);

        assertExperimental(5006, answer);
        assertNull(alice.ims.scscfName);
        assertEquals(INITIAL_SQN, alice.getSqn());
    }

    @Test
    void marWithImpuOfOtherSubscriberGivesIdentitiesDontMatch() throws Exception {
        Message answer = mar(ALICE_IMPI, BOB_IMPU, SCSCF, "Digest-AKAv1-MD5", null);

        assertExperimental(5002, answer);
        assertEquals(INITIAL_SQN, alice.getSqn());
    }

    @Test
    void marResyncOfWrongLengthGivesInvalidAvpLength() throws Exception {
        alice.ims.scscfName = SCSCF;
        byte[] authorization = Arrays.copyOf(concat(RAND, auts(INITIAL_SQN)), 29);

        Message answer = mar(ALICE_IMPI, ALICE_IMPU, SCSCF, "Digest-AKAv1-MD5", authorization);

        assertResult(5014, answer);
        AvpSet failed = answer.getAvps().getAvp(279).getGrouped();
        assertArrayEquals(authorization, failed.getAvp(612, V3GPP).getGrouped().getAvp(610, V3GPP).getOctetString());
        assertNull(answer.getAvps().getAvp(612, V3GPP));
        assertEquals(INITIAL_SQN, alice.getSqn());
    }

    @Test
    void marResyncFromOtherServerGivesUnableToComply() throws Exception {
        alice.ims.scscfName = OTHER_SCSCF;

        Message answer = mar(ALICE_IMPI, ALICE_IMPU, SCSCF, "Digest-AKAv1-MD5", concat(RAND, auts((1000L << 5) | 12)));

        assertResult(5012, answer);
        assertNull(answer.getAvps().getAvp(612, V3GPP));
        assertEquals(INITIAL_SQN, alice.getSqn());
        assertEquals(OTHER_SCSCF, alice.ims.scscfName);
    }

    @Test
    void marResyncWithBadMacSGivesUnableToComplyAndKeepsSqn() throws Exception {
        alice.ims.scscfName = SCSCF;
        byte[] auts = auts((1000L << 5) | 12);
        auts[13] ^= 0x01;

        Message answer = mar(ALICE_IMPI, ALICE_IMPU, SCSCF, "Digest-AKAv1-MD5", concat(RAND, auts));

        assertResult(5012, answer);
        assertNull(answer.getAvps().getAvp(612, V3GPP));
        assertEquals(INITIAL_SQN, alice.getSqn());
    }

    @Test
    void marResyncWithValidAutsResetsSqnAndReturnsVector() throws Exception {
        alice.ims.scscfName = SCSCF;

        Message answer = mar(ALICE_IMPI, ALICE_IMPU, SCSCF + ";transport=tcp", "Digest-AKAv1-MD5", concat(RAND, auts((1000L << 5) | 12)));

        assertResult(2001, answer);
        assertNotNull(answer.getAvps().getAvp(612, V3GPP));
        assertEquals((1001L << 5) | 13, alice.getSqn());
    }

    // --- SAR ---

    @Test
    void sarRegistrationRegistersAndReturnsUserDataWithChargingInformation() throws Exception {
        alice.ims.scscfName = SCSCF;
        alice.ims.authenticationPending = true;

        Message answer = sar(ALICE_IMPI, List.of(ALICE_IMPU), SCSCF, 1, 0);

        assertResult(2001, answer);
        AvpSet avps = answer.getAvps();
        assertEquals(ALICE_IMPI, avps.getAvp(1).getUTF8String());
        String userData = new String(avps.getAvp(606, V3GPP).getOctetString(), StandardCharsets.UTF_8);
        assertTrue(userData.contains("<PrivateID>" + ALICE_IMPI + "</PrivateID>"));
        assertFlags(avps.getAvp(606, V3GPP), true, true);
        Avp charging = avps.getAvp(618, V3GPP);
        assertFlags(charging, true, true);
        assertEquals(CCF, charging.getGrouped().getAvp(621, V3GPP).getUTF8String());
        assertEquals(RegistrationState.REGISTERED, alice.ims.registrationState);
        assertEquals(SCSCF, alice.ims.scscfName);
        assertFalse(alice.ims.authenticationPending);
    }

    @Test
    void sarReRegistrationWithUserDataAvailableOmitsUserData() throws Exception {
        register(alice);

        Message answer = sar(ALICE_IMPI, List.of(ALICE_IMPU), SCSCF, 2, 1);

        assertResult(2001, answer);
        assertEquals(ALICE_IMPI, answer.getAvps().getAvp(1).getUTF8String());
        assertNull(answer.getAvps().getAvp(606, V3GPP));
        assertNull(answer.getAvps().getAvp(618, V3GPP));
    }

    @Test
    void sarFromOtherServerGivesIdentityAlreadyRegisteredAndChangesNothing() throws Exception {
        register(alice);

        Message answer = sar(ALICE_IMPI, List.of(ALICE_IMPU), OTHER_SCSCF, 5, 0);

        assertExperimental(5005, answer);
        assertEquals(SCSCF, answer.getAvps().getAvp(602, V3GPP).getUTF8String());
        assertEquals(ALICE_IMPI, answer.getAvps().getAvp(1).getUTF8String());
        assertEquals(RegistrationState.REGISTERED, alice.ims.registrationState);
        assertEquals(SCSCF, alice.ims.scscfName);
    }

    @Test
    void sarNoAssignmentFromOtherServerGivesUnableToComply() throws Exception {
        register(alice);

        Message answer = sar(ALICE_IMPI, List.of(ALICE_IMPU), OTHER_SCSCF, 0, 0);

        assertResult(5012, answer);
    }

    @Test
    void sarNoAssignmentFromStoredServerReturnsUserData() throws Exception {
        register(alice);

        Message answer = sar(ALICE_IMPI, List.of(ALICE_IMPU), SCSCF, 0, 0);

        assertResult(2001, answer);
        assertNotNull(answer.getAvps().getAvp(606, V3GPP));
        assertNotNull(answer.getAvps().getAvp(618, V3GPP));
    }

    @Test
    void sarUserDeregistrationClearsRegistration() throws Exception {
        register(alice);

        Message answer = sar(ALICE_IMPI, List.of(ALICE_IMPU), SCSCF, 5, 0);

        assertResult(2001, answer);
        assertEquals(ALICE_IMPI, answer.getAvps().getAvp(1).getUTF8String());
        assertNull(answer.getAvps().getAvp(606, V3GPP));
        assertEquals(RegistrationState.NOT_REGISTERED, alice.ims.registrationState);
        assertNull(alice.ims.scscfName);
        assertFalse(alice.ims.authenticationPending);
    }

    @Test
    void sarTimeoutDeregistrationWithoutUserNameLocksByImpu() throws Exception {
        register(alice);

        Message answer = sar(null, List.of(ALICE_IMPU), SCSCF, 4, 0);

        assertResult(2001, answer);
        assertEquals(ALICE_IMPI, answer.getAvps().getAvp(1).getUTF8String());
        assertEquals(RegistrationState.NOT_REGISTERED, alice.ims.registrationState);
    }

    @Test
    void sarDeregistrationStoreServerNameKeepsName() throws Exception {
        register(alice);

        Message answer = sar(ALICE_IMPI, List.of(ALICE_IMPU), SCSCF, 7, 0);

        assertResult(2001, answer);
        assertEquals(RegistrationState.UNREGISTERED, alice.ims.registrationState);
        assertEquals(SCSCF, alice.ims.scscfName);
    }

    @Test
    void sarAuthenticationFailureClearsPendingAndName() throws Exception {
        alice.ims.scscfName = SCSCF;
        alice.ims.authenticationPending = true;

        Message answer = sar(ALICE_IMPI, List.of(ALICE_IMPU), SCSCF, 9, 0);

        assertResult(2001, answer);
        assertFalse(alice.ims.authenticationPending);
        assertNull(alice.ims.scscfName);
    }

    @Test
    void sarUnregisteredUserGivesUnableToComply() throws Exception {
        Message answer = sar(ALICE_IMPI, List.of(ALICE_IMPU), SCSCF, 3, 0);

        assertResult(5012, answer);
        assertEquals(RegistrationState.NOT_REGISTERED, alice.ims.registrationState);
        assertNull(alice.ims.scscfName);
    }

    @Test
    void sarRegistrationWithTwoPublicIdentitiesGivesAvpOccursTooManyTimes() throws Exception {
        alice.ims.publicIdentities.add(new ImsPublicIdentity("sip:mcdata001b@" + DOMAIN, false));

        Message answer = sar(ALICE_IMPI, List.of(ALICE_IMPU, "sip:mcdata001b@" + DOMAIN), SCSCF, 1, 0);

        assertResult(5009, answer);
        AvpSet failed = answer.getAvps().getAvp(279).getGrouped();
        assertEquals(1, failed.size());
        assertEquals("sip:mcdata001b@" + DOMAIN, failed.getAvp(601, V3GPP).getUTF8String());
        assertNull(alice.ims.scscfName);
    }

    @Test
    void sarWithImpuOfOtherSubscriberGivesIdentitiesDontMatch() throws Exception {
        Message answer = sar(ALICE_IMPI, List.of(BOB_IMPU), SCSCF, 1, 0);

        assertExperimental(5002, answer);
        assertEquals(RegistrationState.NOT_REGISTERED, alice.ims.registrationState);
    }

    @Test
    void sarUserUnknownTakesPrecedenceOverIdentitiesDontMatch() throws Exception {
        Message answer = sar(ALICE_IMPI, List.of(BOB_IMPU, "sip:nobody@" + DOMAIN), SCSCF, 5, 0);

        assertExperimental(5001, answer);
    }

    // --- LIR ---

    @Test
    void lirForUnknownImpuGivesUserUnknown() throws Exception {
        Message answer = lir("sip:nobody@" + DOMAIN, false);

        assertExperimental(5001, answer);
    }

    @Test
    void lirForRegisteredUserGivesServerName() throws Exception {
        register(alice);

        Message answer = lir(ALICE_IMPU + ";user=phone", false);

        assertResult(2001, answer);
        assertEquals(SCSCF, answer.getAvps().getAvp(602, V3GPP).getUTF8String());
    }

    @Test
    void lirForUnregisteredUserGivesServerName() throws Exception {
        alice.ims.scscfName = SCSCF;
        alice.ims.registrationState = RegistrationState.UNREGISTERED;

        Message answer = lir(ALICE_IMPU, false);

        assertResult(2001, answer);
        assertEquals(SCSCF, answer.getAvps().getAvp(602, V3GPP).getUTF8String());
    }

    @Test
    void lirForNotRegisteredUserGivesIdentityNotRegistered() throws Exception {
        Message answer = lir(ALICE_IMPU, false);

        assertExperimental(5003, answer);
    }

    @Test
    void lirAfterUserDeregistrationGivesIdentityNotRegistered() throws Exception {
        register(alice);
        sar(ALICE_IMPI, List.of(ALICE_IMPU), SCSCF, 5, 0);

        Message answer = lir(ALICE_IMPU, false);

        assertExperimental(5003, answer);
    }

    @Test
    void lirOriginatingForNotRegisteredUserGivesUnregisteredService() throws Exception {
        Message answer = lir(ALICE_IMPU, true);

        assertExperimental(2003, answer);
        assertEquals(List.of(SCSCF), serverNames(answer));
    }

    @Test
    void lirOriginatingForNotRegisteredUserWithStoredNameGivesServerName() throws Exception {
        alice.ims.scscfName = SCSCF;

        Message answer = lir(ALICE_IMPU, true);

        assertResult(2001, answer);
        assertEquals(SCSCF, answer.getAvps().getAvp(602, V3GPP).getUTF8String());
    }

    // --- helpers ---

    private void register(Subscriber subscriber) {
        subscriber.ims.scscfName = SCSCF;
        subscriber.ims.registrationState = RegistrationState.REGISTERED;
    }

    // Server-Name values inside Server-Capabilities, in order
    private static List<String> serverNames(Message answer) throws Exception {
        List<String> names = new ArrayList<>();
        for (Avp avp : answer.getAvps().getAvp(603, V3GPP).getGrouped().getAvps(602, V3GPP)) {
            names.add(avp.getUTF8String());
        }
        return names;
    }

    private static ServerCapabilitySet capabilitySet(String name, String... serverNames) {
        ServerCapabilitySet set = new ServerCapabilitySet();
        set.name = name;
        set.serverNames.addAll(List.of(serverNames));
        return set;
    }

    private static void assertExperimental(long code, Message answer) throws Exception {
        // 3GPP codes only in Experimental-Result, never next to a Result-Code (TS 29.229 §6.2)
        assertNull(answer.getAvps().getAvp(268));
        Avp experimental = answer.getAvps().getAvp(297);
        assertNotNull(experimental);
        AvpSet group = experimental.getGrouped();
        assertEquals(10415, group.getAvp(266).getUnsigned32());
        assertEquals(code, group.getAvp(298).getUnsigned32());
    }

    private static void assertResult(long code, Message answer) throws Exception {
        assertNull(answer.getAvps().getAvp(297));
        assertEquals(code, answer.getAvps().getAvp(268).getUnsigned32());
    }

    private static void assertFlags(Avp avp, boolean mandatory, boolean vendor) {
        assertEquals(mandatory, avp.isMandatory(), "M flag of AVP " + avp.getCode());
        assertEquals(vendor, avp.isVendorId(), "V flag of AVP " + avp.getCode());
    }

    private Message uar(String impi, String impu, Integer type) throws Exception {
        IMessage request = request(UAR, avps -> {
            avps.addAvp(1, impi, true, false, false);
            avps.addAvp(601, impu, V3GPP, true, false, false);
            avps.addAvp(600, DOMAIN, V3GPP, true, false, true);
            if (type != null) {
                avps.addAvp(623, (int) type, V3GPP, true, false);
            }
        });
        cxService.doUserAuthorizationRequest(session(), new JUserAuthorizationRequestImpl(request));
        return lastAnswer();
    }

    private Message mar(String impi, String impu, String serverName, String scheme, byte[] authorization) throws Exception {
        IMessage request = request(MAR, avps -> {
            avps.addAvp(1, impi, true, false, false);
            avps.addAvp(601, impu, V3GPP, true, false, false);
            avps.addAvp(607, 1L, V3GPP, true, false, true);
            AvpSet item = avps.addGroupedAvp(612, V3GPP, true, false);
            item.addAvp(608, scheme, V3GPP, true, false, false);
            if (authorization != null) {
                item.addAvp(610, authorization, V3GPP, true, false);
            }
            avps.addAvp(602, serverName, V3GPP, true, false, false);
        });
        cxService.doMultimediaAuthRequest(session(), new JMultimediaAuthRequestImpl(request));
        return lastAnswer();
    }

    private Message sar(String impi, List<String> impus, String serverName, int type, int userDataAlreadyAvailable) throws Exception {
        IMessage request = request(SAR, avps -> {
            if (impi != null) {
                avps.addAvp(1, impi, true, false, false);
            }
            for (String impu : impus) {
                avps.addAvp(601, impu, V3GPP, true, false, false);
            }
            avps.addAvp(602, serverName, V3GPP, true, false, false);
            avps.addAvp(614, type, V3GPP, true, false);
            avps.addAvp(624, userDataAlreadyAvailable, V3GPP, true, false);
        });
        cxService.doServerAssignmentRequest(session(), new JServerAssignmentRequestImpl(request));
        return lastAnswer();
    }

    private Message lir(String impu, boolean originating) throws Exception {
        IMessage request = request(LIR, avps -> {
            avps.addAvp(601, impu, V3GPP, true, false, false);
            if (originating) {
                avps.addAvp(633, 0, V3GPP, true, false);
            }
        });
        cxService.doLocationInformationRequest(session(), new JLocationInfoRequestImpl(request));
        return lastAnswer();
    }

    private static IMessage request(int command, Consumer<AvpSet> body) {
        IMessage request = new MessageParser().createEmptyMessage(command, CX);
        request.setRequest(true);
        AvpSet avps = request.getAvps();
        avps.addAvp(263, "scscf." + DOMAIN + ";1;1", true, false, false); // Session-Id
        AvpSet vsai = avps.addGroupedAvp(260, true, false); // Vendor-Specific-Application-Id
        vsai.addAvp(266, V3GPP, true, false, true);
        vsai.addAvp(258, CX, true, false, true);
        avps.addAvp(277, 1, true, false); // Auth-Session-State
        avps.addAvp(264, "scscf." + DOMAIN, true, false, true);
        avps.addAvp(296, DOMAIN, true, false, true);
        avps.addAvp(283, DOMAIN, true, false, true);
        body.accept(avps);
        return request;
    }

    private Message lastAnswer() {
        assertFalse(answers.isEmpty());
        return answers.get(answers.size() - 1);
    }

    private ServerCxDxSession session() {
        return (ServerCxDxSession) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[]{ServerCxDxSession.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "sendUserAuthorizationAnswer" -> answers.add(((JUserAuthorizationAnswer) args[0]).getMessage());
                        case "sendMultimediaAuthAnswer" -> answers.add(((JMultimediaAuthAnswer) args[0]).getMessage());
                        case "sendServerAssignmentAnswer" -> answers.add(((JServerAssignmentAnswer) args[0]).getMessage());
                        case "sendLocationInformationAnswer" -> answers.add(((JLocationInfoAnswer) args[0]).getMessage());
                        default -> throw new UnsupportedOperationException(method.getName());
                    }
                    return null;
                });
    }

    private static Subscriber subscriber(String imsi, String k, String opc, String impi, String impu) {
        Subscriber subscriber = new Subscriber(imsi, null, k, opc, "8000", INITIAL_SQN, new ArrayList<>());
        ImsSubscription ims = new ImsSubscription();
        ims.impi = impi;
        ims.publicIdentities.add(new ImsPublicIdentity(impu, false));
        ims.initialFilterCriteria.add(new InitialFilterCriterion(0, "REGISTER", null, "sip:mcx-as." + DOMAIN, 0, true));
        subscriber.ims = ims;
        return subscriber;
    }

    private static byte[] auts(long sqnMs) throws Exception {
        Milenage<BigIntegerBuffer> milenage = new Milenage<>(hex(ALICE_OPC), Ciphers.createRijndaelCipher(hex(ALICE_K)), BigIntegerBufferFactory.getInstance());
        byte[] sqn = new byte[6];
        for (int i = 0; i < 6; i++) {
            sqn[i] = (byte) (sqnMs >>> (8 * (5 - i)));
        }
        byte[] ak = milenage.f5Star(RAND);
        byte[] conc = new byte[6];
        for (int i = 0; i < 6; i++) {
            conc[i] = (byte) (sqn[i] ^ ak[i]);
        }
        return concat(conc, milenage.f1All(RAND, sqn, new byte[2]).get(MilenageResult.MAC_S));
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }

    private static byte[] hex(String value) {
        try {
            return Hex.decodeHex(value);
        } catch (Exception e) {
            throw new IllegalArgumentException(e);
        }
    }

    // Looks subscribers up by canonical IMPI and IMPU, as DatabaseSubscriberService does
    private static class ImsSubscriberService implements SubscriberService {
        private final List<Subscriber> subscribers;
        ServerCapabilitySet defaultSet;

        ImsSubscriberService(List<Subscriber> subscribers) {
            this.subscribers = subscribers;
        }

        @Override
        public Subscriber getSubscriberByImpi(String impi) {
            for (Subscriber subscriber : subscribers) {
                if (subscriber.ims.impi.equals(ImsIdentities.canonical(impi))) {
                    return subscriber;
                }
            }
            return null;
        }

        @Override
        public Subscriber getSubscriberByImpu(String impu) {
            for (Subscriber subscriber : subscribers) {
                for (ImsPublicIdentity identity : subscriber.ims.publicIdentities) {
                    if (identity.impu.equals(ImsIdentities.canonical(impu))) {
                        return subscriber;
                    }
                }
            }
            return null;
        }

        @Override
        public Subscriber getSubscriberByImpiForUpdate(String impi) {
            return getSubscriberByImpi(impi);
        }

        @Override
        public Subscriber getSubscriberByImpuForUpdate(String impu) {
            return getSubscriberByImpu(impu);
        }

        @Override
        public ServerCapabilitySet getDefaultServerCapabilitySet() {
            return defaultSet;
        }

        @Override
        public Subscriber getSubscriber(String imsi) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Subscriber getSubscriberForUpdate(String imsi) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void saveSubscriber(Subscriber subscriber) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void purgeUE(Subscriber subscriber) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void updateSubscription(Subscriber subscriber) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void withdrawSubscription(Subscriber subscriber) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void deleteSubscription(Subscriber subscriber, APNProfile apnProfile) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void deleteAllSubscriptions(Subscriber subscriber) {
            throw new UnsupportedOperationException();
        }
    }
}
