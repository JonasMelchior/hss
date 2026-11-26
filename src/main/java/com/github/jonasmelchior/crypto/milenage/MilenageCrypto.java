package com.github.jonasmelchior.crypto.milenage;

import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;
import threegpp.milenage.Milenage;
import threegpp.milenage.MilenageResult;
import threegpp.milenage.biginteger.BigIntegerBuffer;
import threegpp.milenage.biginteger.BigIntegerBufferFactory;
import threegpp.milenage.cipher.Ciphers;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;
import java.util.OptionalLong;

/**
 * Milenage (TS 35.206) for one subscriber. Only OPc is used, never OP (TS 35.206 §4.1, §5.1).
 */
public class MilenageCrypto {
    private static final int KEY_LENGTH = 16;
    private static final int RAND_LENGTH = 16;
    private static final int SQN_LENGTH = 6;
    private static final int AMF_LENGTH = 2;
    private static final int AUTS_LENGTH = 14;
    private static final int PLMN_LENGTH = 3;
    // Dummy AMF (all zeros) for MAC-S, TS 33.102 §6.3.3
    private static final byte[] DUMMY_AMF = new byte[AMF_LENGTH];
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final Milenage<BigIntegerBuffer> milenage;

    public MilenageCrypto(String k, String opc) throws MilenageKeyDecodingException {
        byte[] kBytes;
        byte[] opcBytes;

        try {
            kBytes = Hex.decodeHex(k);
            opcBytes = Hex.decodeHex(opc);
        } catch (DecoderException e) {
            throw new MilenageKeyDecodingException("Failed to decode milenage keys: " + e.getMessage());
        }

        if (kBytes.length != KEY_LENGTH || opcBytes.length != KEY_LENGTH) {
            throw new MilenageKeyDecodingException("K and OPc must be " + KEY_LENGTH + " octets");
        }

        this.milenage = new Milenage<>(opcBytes, Ciphers.createRijndaelCipher(kBytes), BigIntegerBufferFactory.getInstance());
    }

    public AuthenticationVector generateVector(long sqn, byte[] amf) {
        byte[] rand = new byte[RAND_LENGTH];
        SECURE_RANDOM.nextBytes(rand);
        return generateVector(rand, sqn, amf);
    }

    AuthenticationVector generateVector(byte[] rand, long sqn, byte[] amf) {
        byte[] sqnBytes = sqnToBytes(sqn);
        Map<MilenageResult, byte[]> f1 = milenage.f1All(rand, sqnBytes, amf);
        Map<MilenageResult, byte[]> f2f5 = milenage.f2f5(rand);

        byte[] autn = new byte[SQN_LENGTH + AMF_LENGTH + 8];
        System.arraycopy(xor(sqnBytes, f2f5.get(MilenageResult.AK)), 0, autn, 0, SQN_LENGTH);
        System.arraycopy(amf, 0, autn, SQN_LENGTH, AMF_LENGTH);
        System.arraycopy(f1.get(MilenageResult.MAC_A), 0, autn, SQN_LENGTH + AMF_LENGTH, 8);

        return new AuthenticationVector(rand.clone(), f2f5.get(MilenageResult.RES), milenage.f3(rand), milenage.f4(rand), autn);
    }

    /**
     * Recovers SQN_MS from AUTS = (SQN_MS xor AK*) || MAC-S, TS 33.102 §6.3.3, without checking MAC-S.
     */
    public long recoverSqnMs(byte[] rand, byte[] auts) {
        checkAuts(rand, auts);
        return bytesToSqn(xor(Arrays.copyOf(auts, SQN_LENGTH), milenage.f5Star(rand)));
    }

    /**
     * Returns SQN_MS if MAC-S in AUTS is valid, otherwise empty. TS 33.102 §6.3.5.
     */
    public OptionalLong verifyAuts(byte[] rand, byte[] auts) {
        long sqnMs = recoverSqnMs(rand, auts);
        byte[] expectedMacS = milenage.f1All(rand, sqnToBytes(sqnMs), DUMMY_AMF).get(MilenageResult.MAC_S);
        byte[] macS = Arrays.copyOfRange(auts, SQN_LENGTH, AUTS_LENGTH);
        if (MessageDigest.isEqual(expectedMacS, macS)) {
            return OptionalLong.of(sqnMs);
        } else {
            return OptionalLong.empty();
        }
    }

    /**
     * KASME = HMAC-SHA-256(CK || IK, S), TS 33.401 A.2 and TS 33.220 B.2.
     */
    public static byte[] calculateKasme(byte[] ck, byte[] ik, byte[] plmn, byte[] sqnXorAk) throws NoSuchAlgorithmException, InvalidKeyException {
        byte[] k = new byte[ck.length + ik.length];
        System.arraycopy(ck, 0, k, 0, ck.length);
        System.arraycopy(ik, 0, k, ck.length, ik.length);

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(k, "HmacSHA256"));
        return mac.doFinal(kasmeInput(plmn, sqnXorAk));
    }

    static byte[] kasmeInput(byte[] plmn, byte[] sqnXorAk) {
        if (plmn == null || plmn.length != PLMN_LENGTH) {
            throw new IllegalArgumentException("PLMN (SN id) must be " + PLMN_LENGTH + " octets");
        }

        byte[] s = new byte[14];
        s[0] = 0x10; // FC
        System.arraycopy(plmn, 0, s, 1, PLMN_LENGTH); // P0 = SN id
        s[4] = 0x00; // L0 (hi)
        s[5] = 0x03; // L0 (lo)
        System.arraycopy(sqnXorAk, 0, s, 6, SQN_LENGTH); // P1 = SQN ^ AK
        s[12] = 0x00; // L1 (hi)
        s[13] = 0x06; // L1 (lo)
        return s;
    }

    private static void checkAuts(byte[] rand, byte[] auts) {
        if (rand.length != RAND_LENGTH || auts.length != AUTS_LENGTH) {
            throw new IllegalArgumentException("RAND must be " + RAND_LENGTH + " and AUTS " + AUTS_LENGTH + " octets");
        }
    }

    static byte[] sqnToBytes(long sqn) {
        byte[] bytes = new byte[SQN_LENGTH];
        for (int i = 0; i < SQN_LENGTH; i++) {
            bytes[i] = (byte) (sqn >>> (8 * (SQN_LENGTH - 1 - i)));
        }
        return bytes;
    }

    static long bytesToSqn(byte[] bytes) {
        long sqn = 0;
        for (int i = 0; i < SQN_LENGTH; i++) {
            sqn = (sqn << 8) | (bytes[i] & 0xFF);
        }
        return sqn;
    }

    private static byte[] xor(byte[] a, byte[] b) {
        byte[] result = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            result[i] = (byte) (a[i] ^ b[i]);
        }
        return result;
    }
}
