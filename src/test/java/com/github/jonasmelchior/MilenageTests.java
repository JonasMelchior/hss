package com.github.jonasmelchior;

import com.github.jonasmelchior.crypto.milenage.MilenageCrypto;
import io.quarkus.test.junit.QuarkusTest;
import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;
import org.junit.jupiter.api.Test;
import threegpp.milenage.MilenageResult;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Map;
import java.util.concurrent.ExecutionException;

@org.junit.jupiter.api.Tag("unit")
public class MilenageTests {
    @Test
    void testCryptoStuff() throws Exception {
        MilenageCrypto milenageCrypto = new MilenageCrypto("00112233445566778899AABBCCDDEEFF", "00000000000000000000000000000000", "0000", 0L);
        Map<MilenageResult, byte []> milenageResultMap = milenageCrypto.calculateAuthenticationInformationAnswer();
        
        byte[] ck = milenageResultMap.get(MilenageResult.CK);
        byte[] ik = milenageResultMap.get(MilenageResult.IK);
        
        System.out.println("CK length: " + ck.length);
        System.out.println("IK length: " + ik.length);
        
        byte[] kasme = milenageCrypto.calculateKasme(
                ck,
                ik,
                Hex.decodeHex("32F810"),
                milenageCrypto.getSqn(),
                milenageResultMap.get(MilenageResult.AK)
        );
        
        System.out.println("Actual KASME length: " + kasme.length);
        org.junit.jupiter.api.Assertions.assertEquals(32, kasme.length);
    }
}
