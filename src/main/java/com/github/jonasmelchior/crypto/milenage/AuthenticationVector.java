package com.github.jonasmelchior.crypto.milenage;

import java.util.Arrays;

public record AuthenticationVector(byte[] rand, byte[] xres, byte[] ck, byte[] ik, byte[] autn) {

    /**
     * SQN xor AK, the first 6 octets of AUTN (TS 33.102 §6.3.2).
     */
    public byte[] sqnXorAk() {
        return Arrays.copyOf(autn, 6);
    }
}
