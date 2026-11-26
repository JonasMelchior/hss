package com.github.jonasmelchior.service.subscriber;

import com.github.jonasmelchior.crypto.milenage.AuthenticationVector;
import com.github.jonasmelchior.crypto.milenage.Domain;
import com.github.jonasmelchior.data.Subscriber;
import org.apache.commons.codec.binary.Hex;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import threegpp.milenage.Milenage;
import threegpp.milenage.MilenageResult;
import threegpp.milenage.biginteger.BigIntegerBuffer;
import threegpp.milenage.biginteger.BigIntegerBufferFactory;
import threegpp.milenage.cipher.Ciphers;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

class AuthenticationVectorServiceTest {
    // TS 35.208 Test Set 1
    static final String K = "465b5ce8b199b49faa5f0a2ee238a6bc";
    static final String OPC = "cd63cb71954a9f4e48a5994e37a02baf";
    static final byte[] RAND = hex("23553cbe9637a89d218ae64dae47bf35");
    static final long DEFAULT_DELTA = 1L << 28;

    AuthenticationVectorService service;

    @BeforeEach
    void setUp() {
        service = new AuthenticationVectorService(DEFAULT_DELTA);
    }

    @Test
    void nextIncrementsSeqAndCyclesInd() {
        assertEquals(sqn(1, 1), AuthenticationVectorService.next(sqn(0, 0)));
        assertEquals(sqn(8, 5), AuthenticationVectorService.next(sqn(7, 4)));
        assertEquals(sqn(6, 0), AuthenticationVectorService.next(sqn(5, 31)));
    }

    @Test
    void nextRefusesToOverflow() {
        assertThrows(IllegalStateException.class, () -> AuthenticationVectorService.next(sqn(AuthenticationVectorService.MAX_SEQ, 0)));
    }

    @Test
    void nextVectorStoresAndUsesNextSqn() throws Exception {
        Subscriber subscriber = subscriber("b9b9", sqn(41, 31));

        AuthenticationVector vector = service.nextVector(subscriber, Domain.EPS);

        assertEquals(sqn(42, 0), subscriber.getSqn());
        byte[] ak = milenage().f2f5(vector.rand()).get(MilenageResult.AK);
        assertArrayEquals(sqnBytes(sqn(42, 0)), xor(vector.sqnXorAk(), ak));

        service.nextVector(subscriber, Domain.EPS);
        assertEquals(sqn(43, 1), subscriber.getSqn());
    }

    @Test
    void nextVectorSetsSeparationBitPerDomain() throws Exception {
        Subscriber eps = subscriber("0000", 0);
        Subscriber ims = subscriber("ffff", 0);

        AuthenticationVector epsVector = service.nextVector(eps, Domain.EPS);
        AuthenticationVector imsVector = service.nextVector(ims, Domain.IMS);

        // AMF is AUTN octets 6..7
        assertEquals((byte) 0x80, epsVector.autn()[6]);
        assertEquals((byte) 0x00, epsVector.autn()[7]);
        assertEquals((byte) 0x7f, imsVector.autn()[6]);
        assertEquals((byte) 0xff, imsVector.autn()[7]);
        assertEquals("0000", eps.getAmf());
    }

    @Test
    void resynchroniseInRangeChangesNothing() throws Exception {
        Subscriber subscriber = subscriber("8000", sqn(100, 3));

        assertTrue(service.resynchronise(subscriber, RAND, auts(sqn(100, 7))));
        assertEquals(sqn(100, 3), subscriber.getSqn());
    }

    @Test
    void resynchroniseInRangeDoesNotCheckMacS() throws Exception {
        Subscriber subscriber = subscriber("8000", sqn(100, 3));
        byte[] auts = auts(sqn(99, 0));
        auts[13] ^= 0x01;

        assertTrue(service.resynchronise(subscriber, RAND, auts));
        assertEquals(sqn(100, 3), subscriber.getSqn());
    }

    @Test
    void resynchroniseOutOfRangeResetsToSqnMs() throws Exception {
        Subscriber subscriber = subscriber("8000", sqn(100, 3));

        assertTrue(service.resynchronise(subscriber, RAND, auts(sqn(1000, 12))));
        assertEquals(sqn(1000, 12), subscriber.getSqn());

        service.nextVector(subscriber, Domain.EPS);
        assertEquals(sqn(1001, 13), subscriber.getSqn());
    }

    @Test
    void resynchroniseTooFarBehindResetsToSqnMs() throws Exception {
        Subscriber subscriber = subscriber("8000", sqn(DEFAULT_DELTA + 10, 0));

        assertTrue(service.resynchronise(subscriber, RAND, auts(sqn(5, 0))));
        assertEquals(sqn(5, 0), subscriber.getSqn());
    }

    @Test
    void resynchroniseWithBadMacSFails() throws Exception {
        Subscriber subscriber = subscriber("8000", sqn(100, 3));
        byte[] auts = auts(sqn(1000, 12));
        auts[13] ^= 0x01;

        assertFalse(service.resynchronise(subscriber, RAND, auts));
        assertEquals(sqn(100, 3), subscriber.getSqn());
    }

    @Test
    void resynchroniseWithSeqMsAtMaximumFails() throws Exception {
        Subscriber subscriber = subscriber("8000", sqn(100, 3));

        assertFalse(service.resynchronise(subscriber, RAND, auts(sqn(AuthenticationVectorService.MAX_SEQ, 31))));
        assertEquals(sqn(100, 3), subscriber.getSqn());
    }

    @Test
    void resynchroniseWithSeqMsJustBelowMaximumSucceeds() throws Exception {
        Subscriber subscriber = subscriber("8000", sqn(100, 3));
        long sqnMs = sqn(AuthenticationVectorService.MAX_SEQ - 1, 31);

        assertTrue(service.resynchronise(subscriber, RAND, auts(sqnMs)));
        assertEquals(sqnMs, subscriber.getSqn());
        service.nextVector(subscriber, Domain.EPS);
        assertEquals(sqn(AuthenticationVectorService.MAX_SEQ, 0), subscriber.getSqn());
    }

    @Test
    void resynchroniseUsesConfiguredDelta() throws Exception {
        Subscriber subscriber = subscriber("8000", sqn(100, 3));
        assertTrue(service.resynchronise(subscriber, RAND, auts(sqn(90, 0))));
        assertEquals(sqn(100, 3), subscriber.getSqn());

        service = new AuthenticationVectorService(4);
        assertTrue(service.resynchronise(subscriber, RAND, auts(sqn(90, 0))));
        assertEquals(sqn(90, 0), subscriber.getSqn());
    }

    @Test
    void defaultDeltaIsConfigured() throws Exception {
        Properties properties = new Properties();
        try (InputStream in = getClass().getResourceAsStream("/application.properties")) {
            properties.load(in);
        }
        assertEquals(DEFAULT_DELTA, Long.parseLong(properties.getProperty("hss.auc.sqn-delta")));
    }

    static long sqn(long seq, long ind) {
        return (seq << AuthenticationVectorService.IND_BITS) | ind;
    }

    static Subscriber subscriber(String amf, long sqn) {
        return new Subscriber("001010000000001", "1000", K, OPC, amf, sqn, new ArrayList<>());
    }

    /**
     * AUTS = (SQN_MS xor f5*) || f1*(SQN_MS, RAND, AMF=0000), TS 33.102 §6.3.3.
     */
    static byte[] auts(long sqnMs) throws Exception {
        Milenage<BigIntegerBuffer> milenage = milenage();
        byte[] sqn = sqnBytes(sqnMs);
        byte[] conc = xor(sqn, milenage.f5Star(RAND));
        byte[] macS = milenage.f1All(RAND, sqn, new byte[2]).get(MilenageResult.MAC_S);
        byte[] auts = new byte[14];
        System.arraycopy(conc, 0, auts, 0, 6);
        System.arraycopy(macS, 0, auts, 6, 8);
        return auts;
    }

    static Milenage<BigIntegerBuffer> milenage() throws Exception {
        return new Milenage<>(hex(OPC), Ciphers.createRijndaelCipher(hex(K)), BigIntegerBufferFactory.getInstance());
    }

    static byte[] sqnBytes(long sqn) {
        byte[] bytes = new byte[6];
        for (int i = 0; i < 6; i++) {
            bytes[i] = (byte) (sqn >>> (8 * (5 - i)));
        }
        return bytes;
    }

    static byte[] xor(byte[] a, byte[] b) {
        byte[] result = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            result[i] = (byte) (a[i] ^ b[i]);
        }
        return result;
    }

    static byte[] hex(String value) {
        try {
            return Hex.decodeHex(value);
        } catch (Exception e) {
            throw new IllegalArgumentException(e);
        }
    }
}
