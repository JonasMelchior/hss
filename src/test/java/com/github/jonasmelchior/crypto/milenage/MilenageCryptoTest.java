package com.github.jonasmelchior.crypto.milenage;

import org.apache.commons.codec.binary.Hex;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import threegpp.milenage.Milenage;
import threegpp.milenage.MilenageResult;
import threegpp.milenage.biginteger.BigIntegerBuffer;
import threegpp.milenage.biginteger.BigIntegerBufferFactory;
import threegpp.milenage.cipher.Ciphers;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;
import java.util.OptionalLong;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

class MilenageCryptoTest {

    /**
     * TS 35.208 v18.0.0 §4.3 test set (hex).
     */
    record TestSet(String name, String k, String rand, String sqn, String amf, String op, String opc,
                   String f1, String f1Star, String f2, String f5, String f3, String f4, String f5Star) {
        @Override
        public String toString() {
            return name;
        }
    }

    // Sets 1 and 2 are identical, so set 2 is left out.
    static Stream<TestSet> testSets() {
        return Stream.of(
                new TestSet("Test Set 1",
                        "465b5ce8b199b49faa5f0a2ee238a6bc", "23553cbe9637a89d218ae64dae47bf35", "ff9bb4d0b607", "b9b9",
                        "cdc202d5123e20f62b6d676ac72cb318", "cd63cb71954a9f4e48a5994e37a02baf",
                        "4a9ffac354dfafb3", "01cfaf9ec4e871e9", "a54211d5e3ba50bf", "aa689c648370",
                        "b40ba9a3c58b2a05bbf0d987b21bf8cb", "f769bcd751044604127672711c6d3441", "451e8beca43b"),
                new TestSet("Test Set 3",
                        "fec86ba6eb707ed08905757b1bb44b8f", "9f7c8d021accf4db213ccff0c7f71a6a", "9d0277595ffc", "725c",
                        "dbc59adcb6f9a0ef735477b7fadf8374", "1006020f0a478bf6b699f15c062e42b3",
                        "9cabc3e99baf7281", "95814ba2b3044324", "8011c48c0c214ed2", "33484dc2136b",
                        "5dbdbb2954e8f3cde665b046179a5098", "59a92d3b476a0443487055cf88b2307b", "deacdd848cc6"),
                new TestSet("Test Set 4",
                        "9e5944aea94b81165c82fbf9f32db751", "ce83dbc54ac0274a157c17f80d017bd6", "0b604a81eca8", "9e09",
                        "223014c5806694c007ca1eeef57f004f", "a64a507ae1a2a98bb88eb4210135dc87",
                        "74a58220cba84c49", "ac2cc74a96871837", "f365cd683cd92e96", "f0b9c08ad02e",
                        "e203edb3971574f5a94b0d61b816345d", "0c4524adeac041c4dd830d20854fc46b", "6085a86c6f63"),
                new TestSet("Test Set 19",
                        "5122250214c33e723a5dd523fc145fc0", "81e92b6c0ee0e12ebceba8d92a99dfa5", "16f3b3f70fc2", "c3ab",
                        "c9e8763286b5b9ffbdf56e1297d0887b", "981d464c7c52eb6e5036234984ad0bcf",
                        "2a5c23d15ee351d5", "62dae3853f3af9d2", "28d7b0f2a2ec3de5", "ada15aeb7bb8",
                        "5349fbe098649f948f5d2e973a81c00f", "9744871ad32bf9bbd1dd5ce54e3e2e5a", "d461bc15475d")
        );
    }

    @ParameterizedTest
    @MethodSource("testSets")
    void generateVectorMatchesTestSet(TestSet set) throws Exception {
        MilenageCrypto crypto = new MilenageCrypto(set.k(), set.opc());
        byte[] rand = hex(set.rand());
        byte[] sqn = hex(set.sqn());
        byte[] amf = hex(set.amf());

        AuthenticationVector vector = crypto.generateVector(rand, MilenageCrypto.bytesToSqn(sqn), amf);

        assertArrayEquals(rand, vector.rand());
        assertArrayEquals(hex(set.f2()), vector.xres());
        assertArrayEquals(hex(set.f3()), vector.ck());
        assertArrayEquals(hex(set.f4()), vector.ik());
        // AUTN = SQN xor AK || AMF || MAC-A, AK = f5, MAC-A = f1
        assertArrayEquals(concat(xor(sqn, hex(set.f5())), amf, hex(set.f1())), vector.autn());
        assertArrayEquals(xor(sqn, hex(set.f5())), vector.sqnXorAk());
    }

    @ParameterizedTest
    @MethodSource("testSets")
    void f1StarAndF5StarMatchTestSet(TestSet set) throws Exception {
        Milenage<BigIntegerBuffer> milenage = milenage(set);
        byte[] rand = hex(set.rand());

        assertArrayEquals(hex(set.f1Star()), milenage.f1All(rand, hex(set.sqn()), hex(set.amf())).get(MilenageResult.MAC_S));
        assertArrayEquals(hex(set.f5Star()), milenage.f5Star(rand));
    }

    @ParameterizedTest
    @MethodSource("testSets")
    void opcFromOpMatchesTestSet(TestSet set) throws Exception {
        byte[] opc = Milenage.calculateOPc(hex(set.op()), Ciphers.createRijndaelCipher(hex(set.k())), BigIntegerBufferFactory.getInstance());
        assertArrayEquals(hex(set.opc()), opc);
    }

    @ParameterizedTest
    @MethodSource("testSets")
    void verifyAutsRecoversSqnMs(TestSet set) throws Exception {
        MilenageCrypto crypto = new MilenageCrypto(set.k(), set.opc());
        byte[] rand = hex(set.rand());
        byte[] auts = buildAuts(set, rand, hex(set.sqn()));

        assertArrayEquals(xor(hex(set.sqn()), hex(set.f5Star())), Arrays.copyOf(auts, 6));
        assertEquals(OptionalLong.of(MilenageCrypto.bytesToSqn(hex(set.sqn()))), crypto.verifyAuts(rand, auts));
        assertEquals(MilenageCrypto.bytesToSqn(hex(set.sqn())), crypto.recoverSqnMs(rand, auts));
    }

    @ParameterizedTest
    @MethodSource("testSets")
    void verifyAutsRejectsTamperedMacS(TestSet set) throws Exception {
        MilenageCrypto crypto = new MilenageCrypto(set.k(), set.opc());
        byte[] rand = hex(set.rand());
        byte[] auts = buildAuts(set, rand, hex(set.sqn()));
        auts[13] ^= 0x01;

        assertTrue(crypto.verifyAuts(rand, auts).isEmpty());
    }

    @Test
    void verifyAutsRejectsMacSComputedWithNonZeroAmf() throws Exception {
        TestSet set = testSets().findFirst().orElseThrow();
        MilenageCrypto crypto = new MilenageCrypto(set.k(), set.opc());
        byte[] rand = hex(set.rand());
        // The set's f1* uses the set's AMF, not the dummy AMF 0000
        byte[] auts = concat(xor(hex(set.sqn()), hex(set.f5Star())), hex(set.f1Star()));

        assertTrue(crypto.verifyAuts(rand, auts).isEmpty());
    }

    @Test
    void separationBitFollowsDomain() {
        for (String stored : new String[]{"0000", "8000", "b9b9", "7fff", "ffff"}) {
            byte[] amf = hex(stored);
            byte[] eps = Domain.EPS.amf(amf);
            byte[] ims = Domain.IMS.amf(amf);

            assertEquals(0x80, eps[0] & 0x80, stored);
            assertEquals(0x00, ims[0] & 0x80, stored);
            assertEquals(amf[0] & 0x7F, eps[0] & 0x7F, stored);
            assertEquals(amf[0] & 0x7F, ims[0] & 0x7F, stored);
            assertEquals(amf[1], eps[1], stored);
            assertEquals(amf[1], ims[1], stored);
        }
        byte[] stored = hex("0000");
        Domain.EPS.amf(stored);
        assertArrayEquals(hex("0000"), stored, "stored AMF is not modified");
    }

    @Test
    void kasmeInputLayout() {
        byte[] plmn = hex("00f110");
        byte[] sqnXorAk = hex("010203040506");

        // S = FC || P0 || L0 || P1 || L1, TS 33.401 A.2
        assertArrayEquals(hex("10" + "00f110" + "0003" + "010203040506" + "0006"), MilenageCrypto.kasmeInput(plmn, sqnXorAk));
    }

    @Test
    void kasmeIsHmacSha256OverInputKeyedWithCkIk() throws Exception {
        byte[] ck = hex("b40ba9a3c58b2a05bbf0d987b21bf8cb");
        byte[] ik = hex("f769bcd751044604127672711c6d3441");
        byte[] plmn = hex("00f110");
        byte[] sqnXorAk = hex("55f328b43577");

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(concat(ck, ik), "HmacSHA256"));
        byte[] expected = mac.doFinal(hex("10" + "00f110" + "0003" + "55f328b43577" + "0006"));

        assertArrayEquals(expected, MilenageCrypto.calculateKasme(ck, ik, plmn, sqnXorAk));
    }

    @Test
    void kasmeRejectsPlmnThatIsNotThreeOctets() {
        byte[] ck = new byte[16];
        byte[] ik = new byte[16];
        byte[] sqnXorAk = new byte[6];

        assertThrows(IllegalArgumentException.class, () -> MilenageCrypto.calculateKasme(ck, ik, hex("00f1"), sqnXorAk));
        assertThrows(IllegalArgumentException.class, () -> MilenageCrypto.calculateKasme(ck, ik, hex("00f11000"), sqnXorAk));
        assertThrows(IllegalArgumentException.class, () -> MilenageCrypto.calculateKasme(ck, ik, null, sqnXorAk));
    }

    @Test
    void constructorRejectsBadKeys() {
        assertThrows(MilenageKeyDecodingException.class, () -> new MilenageCrypto("zz", "00000000000000000000000000000000"));
        assertThrows(MilenageKeyDecodingException.class, () -> new MilenageCrypto("0011", "00000000000000000000000000000000"));
    }

    @Test
    void sqnRoundTrip() {
        long sqn = 0xff9bb4d0b607L;
        assertArrayEquals(hex("ff9bb4d0b607"), MilenageCrypto.sqnToBytes(sqn));
        assertEquals(sqn, MilenageCrypto.bytesToSqn(hex("ff9bb4d0b607")));
    }

    /**
     * AUTS = (SQN xor f5*) || f1*(SQN, RAND, AMF=0000), TS 33.102 §6.3.3.
     */
    static byte[] buildAuts(TestSet set, byte[] rand, byte[] sqn) throws Exception {
        Milenage<BigIntegerBuffer> milenage = milenage(set);
        byte[] macS = milenage.f1All(rand, sqn, new byte[2]).get(MilenageResult.MAC_S);
        return concat(xor(sqn, milenage.f5Star(rand)), macS);
    }

    private static Milenage<BigIntegerBuffer> milenage(TestSet set) throws Exception {
        return new Milenage<>(hex(set.opc()), Ciphers.createRijndaelCipher(hex(set.k())), BigIntegerBufferFactory.getInstance());
    }

    static byte[] hex(String value) {
        try {
            return Hex.decodeHex(value);
        } catch (Exception e) {
            throw new IllegalArgumentException(e);
        }
    }

    static byte[] xor(byte[] a, byte[] b) {
        byte[] result = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            result[i] = (byte) (a[i] ^ b[i]);
        }
        return result;
    }

    static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) {
            length += part.length;
        }
        byte[] result = new byte[length];
        int offset = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, result, offset, part.length);
            offset += part.length;
        }
        return result;
    }
}
