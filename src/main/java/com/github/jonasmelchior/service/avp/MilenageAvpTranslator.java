package com.github.jonasmelchior.service.avp;

import com.github.jonasmelchior.crypto.milenage.AuthenticationVector;
import com.github.jonasmelchior.crypto.milenage.MilenageCrypto;
import org.jdiameter.api.AvpSet;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

public class MilenageAvpTranslator {
    public static void populateAuthInfo(AvpSet authenticationInfoAvpSet, byte[] plmn, AuthenticationVector vector) throws NoSuchAlgorithmException, InvalidKeyException {

        AvpSet EUtranVectorAvpSet = authenticationInfoAvpSet.addGroupedAvp(1414, 10415, false, false);
        // RAND
        EUtranVectorAvpSet.addAvp(1447, vector.rand(), 10415, false, false);
        // XRES
        EUtranVectorAvpSet.addAvp(1448, vector.xres(), 10415, false, false);
        // AUTN
        EUtranVectorAvpSet.addAvp(1449, vector.autn(), 10415, false, false);
        //KASME
        EUtranVectorAvpSet.addAvp(1450, MilenageCrypto.calculateKasme(
                vector.ck(),
                vector.ik(),
                plmn,
                vector.sqnXorAk()
        ), 10415, false, false);
    }
}
