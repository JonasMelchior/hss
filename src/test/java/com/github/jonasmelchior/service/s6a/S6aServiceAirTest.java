package com.github.jonasmelchior.service.s6a;

import com.github.jonasmelchior.data.APNProfile;
import com.github.jonasmelchior.data.ServerCapabilitySet;
import com.github.jonasmelchior.data.Subscriber;
import com.github.jonasmelchior.service.subscriber.AuthenticationVectorService;
import com.github.jonasmelchior.service.subscriber.SubscriberService;
import org.apache.commons.codec.binary.Hex;
import org.jdiameter.api.Avp;
import org.jdiameter.api.AvpSet;
import org.jdiameter.api.Message;
import org.jdiameter.api.s6a.ServerS6aSession;
import org.jdiameter.api.s6a.events.JAuthenticationInformationAnswer;
import org.jdiameter.client.api.IMessage;
import org.jdiameter.client.impl.parser.MessageParser;
import org.jdiameter.common.impl.app.s6a.JAuthenticationInformationRequestImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import threegpp.milenage.Milenage;
import threegpp.milenage.MilenageResult;
import threegpp.milenage.biginteger.BigIntegerBuffer;
import threegpp.milenage.biginteger.BigIntegerBufferFactory;
import threegpp.milenage.cipher.Ciphers;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class S6aServiceAirTest {
    // TS 35.208 Test Set 1
    static final String K = "465b5ce8b199b49faa5f0a2ee238a6bc";
    static final String OPC = "cd63cb71954a9f4e48a5994e37a02baf";
    static final byte[] RAND = hex("23553cbe9637a89d218ae64dae47bf35");
    static final String IMSI = "001010000000001";
    static final long INITIAL_SQN = (100L << 5) | 3;

    S6aService s6aService;
    Subscriber subscriber;
    List<JAuthenticationInformationAnswer> answers;

    @BeforeEach
    void setUp() {
        subscriber = new Subscriber(IMSI, "1000", K, OPC, "8000", INITIAL_SQN, new ArrayList<>());
        s6aService = new S6aService();
        s6aService.subscriberService = new SingleSubscriberService(subscriber);
        s6aService.authenticationVectorService = new AuthenticationVectorService(1L << 28);
        answers = new ArrayList<>();
    }

    @Test
    void airWithoutResyncReturnsVector() throws Exception {
        s6aService.doAuthenticationInformationRequestEvent(session(), air(null));

        Message answer = singleAnswer();
        assertEquals(2001, answer.getAvps().getAvp(Avp.RESULT_CODE).getUnsigned32());
        AvpSet vector = answer.getAvps().getAvp(1413, 10415).getGrouped().getAvp(1414, 10415).getGrouped();
        assertEquals(16, vector.getAvp(1447, 10415).getOctetString().length);
        assertEquals(16, vector.getAvp(1449, 10415).getOctetString().length);
        assertEquals(32, vector.getAvp(1450, 10415).getOctetString().length);
        assertEquals((101L << 5) | 4, subscriber.getSqn());
    }

    @Test
    void resyncInfoOfWrongLengthGivesInvalidAvpLength() throws Exception {
        byte[] resynchronizationInfo = Arrays.copyOf(concat(RAND, auts(INITIAL_SQN)), 29);
        s6aService.doAuthenticationInformationRequestEvent(session(), air(resynchronizationInfo));

        Message answer = singleAnswer();
        assertEquals(5014, answer.getAvps().getAvp(Avp.RESULT_CODE).getUnsigned32());
        Avp failedAvp = answer.getAvps().getAvp(Avp.FAILED_AVP);
        assertNotNull(failedAvp);
        Avp requested = failedAvp.getGrouped().getAvp(1408, 10415);
        assertNotNull(requested);
        assertArrayEquals(resynchronizationInfo, requested.getGrouped().getAvp(1411, 10415).getOctetString());
        assertNull(answer.getAvps().getAvp(1413, 10415));
        assertEquals(INITIAL_SQN, subscriber.getSqn());
    }

    @Test
    void resyncWithBadMacSGivesExperimentalResult4181WithoutResultCode() throws Exception {
        byte[] auts = auts((1000L << 5) | 12);
        auts[13] ^= 0x01;

        s6aService.doAuthenticationInformationRequestEvent(session(), air(concat(RAND, auts)));

        Message answer = singleAnswer();
        assertNull(answer.getAvps().getAvp(Avp.RESULT_CODE));
        AvpSet experimentalResult = answer.getAvps().getAvp(Avp.EXPERIMENTAL_RESULT).getGrouped();
        assertEquals(10415, experimentalResult.getAvp(Avp.VENDOR_ID).getUnsigned32());
        assertEquals(4181, experimentalResult.getAvp(Avp.EXPERIMENTAL_RESULT_CODE).getUnsigned32());
        assertNull(answer.getAvps().getAvp(1413, 10415));
        assertEquals(INITIAL_SQN, subscriber.getSqn());
    }

    @Test
    void resyncWithValidAutsResetsSqnAndReturnsVector() throws Exception {
        long sqnMs = (1000L << 5) | 12;

        s6aService.doAuthenticationInformationRequestEvent(session(), air(concat(RAND, auts(sqnMs))));

        Message answer = singleAnswer();
        assertEquals(2001, answer.getAvps().getAvp(Avp.RESULT_CODE).getUnsigned32());
        assertNotNull(answer.getAvps().getAvp(1413, 10415));
        assertEquals((1001L << 5) | 13, subscriber.getSqn());
    }

    private Message singleAnswer() throws Exception {
        assertEquals(1, answers.size());
        return answers.get(0).getMessage();
    }

    private ServerS6aSession session() {
        return (ServerS6aSession) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[]{ServerS6aSession.class},
                (proxy, method, args) -> {
                    if (method.getName().equals("sendAuthenticationInformationAnswer")) {
                        answers.add((JAuthenticationInformationAnswer) args[0]);
                        return null;
                    } else {
                        throw new UnsupportedOperationException(method.getName());
                    }
                });
    }

    private static JAuthenticationInformationRequestImpl air(byte[] resynchronizationInfo) {
        IMessage request = new MessageParser().createEmptyMessage(318, 16777251);
        request.setRequest(true);
        AvpSet avps = request.getAvps();
        avps.addAvp(Avp.ORIGIN_HOST, "mme.ims.mnc001.mcc001.3gppnetwork.org", true, false, true);
        avps.addAvp(Avp.ORIGIN_REALM, "ims.mnc001.mcc001.3gppnetwork.org", true, false, true);
        avps.addAvp(1, IMSI, true, false, false); // User-Name
        avps.addAvp(1407, hex("00f110"), 10415, true, false); // Visited-PLMN-Id
        AvpSet requested = avps.addGroupedAvp(1408, 10415, true, false); // Requested-EUTRAN-Authentication-Info
        requested.addAvp(1410, 1L, 10415, true, false, true); // Number-Of-Requested-Vectors
        if (resynchronizationInfo != null) {
            requested.addAvp(1411, resynchronizationInfo, 10415, true, false); // Re-Synchronization-Info
        }
        return new JAuthenticationInformationRequestImpl(request);
    }

    private static byte[] auts(long sqnMs) throws Exception {
        Milenage<BigIntegerBuffer> milenage = new Milenage<>(hex(OPC), Ciphers.createRijndaelCipher(hex(K)), BigIntegerBufferFactory.getInstance());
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

    private static class SingleSubscriberService implements SubscriberService {
        private final Subscriber subscriber;

        SingleSubscriberService(Subscriber subscriber) {
            this.subscriber = subscriber;
        }

        @Override
        public Subscriber getSubscriber(String imsi) {
            return subscriber;
        }

        @Override
        public Subscriber getSubscriberForUpdate(String imsi) {
            return subscriber;
        }

        @Override
        public Subscriber getSubscriberByImpi(String impi) {
            return null;
        }

        @Override
        public Subscriber getSubscriberByImpu(String impu) {
            return null;
        }

        @Override
        public Subscriber getSubscriberByImpiForUpdate(String impi) {
            return null;
        }

        @Override
        public Subscriber getSubscriberByImpuForUpdate(String impu) {
            return null;
        }

        @Override
        public ServerCapabilitySet getDefaultServerCapabilitySet() {
            return null;
        }

        @Override
        public void saveSubscriber(Subscriber subscriber) {
        }

        @Override
        public void purgeUE(Subscriber subscriber) {
        }

        @Override
        public void updateSubscription(Subscriber subscriber) {
        }

        @Override
        public void withdrawSubscription(Subscriber subscriber) {
        }

        @Override
        public void deleteSubscription(Subscriber subscriber, APNProfile apnProfile) {
        }

        @Override
        public void deleteAllSubscriptions(Subscriber subscriber) {
        }
    }
}
