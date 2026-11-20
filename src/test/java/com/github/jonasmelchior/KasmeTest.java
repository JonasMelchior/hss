package com.github.jonasmelchior;

import com.github.jonasmelchior.crypto.milenage.MilenageCrypto;
import org.apache.commons.codec.binary.Hex;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;

public class KasmeTest {
    @Test
    void testKasmeLength() throws Exception {
        byte[] ck = new byte[32]; // Simulate 32-byte (hex) CK
        byte[] ik = new byte[32]; // Simulate 32-byte (hex) IK
        byte[] plmn = Hex.decodeHex("32F810");
        byte[] sqn = new byte[6];
        byte[] ak = new byte[6];

        MilenageCrypto milenageCrypto = new MilenageCrypto("00112233445566778899AABBCCDDEEFF", "00000000000000000000000000000000", "0000", 0L);
        byte[] kasme = milenageCrypto.calculateKasme(ck, ik, plmn, sqn, ak);

        System.out.println("KASME length (with 32-byte inputs): " + kasme.length);
        assertEquals(32, kasme.length, "KASME should always be 32 bytes long for HmacSHA256");
    }
}
