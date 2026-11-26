package com.github.jonasmelchior.crypto.milenage;

/**
 * Domain an authentication vector is generated for. It sets the AMF separation bit
 * (bit 0, the MSB, TS 33.102 Annex H): 1 for EPS (TS 33.401 §6.1.2), 0 for IMS,
 * whose CK and IK leave the HSS.
 */
public enum Domain {
    EPS(true),
    IMS(false);

    private static final int SEPARATION_BIT = 0x80; // bit 0 of the first AMF octet

    private final boolean separationBit;

    Domain(boolean separationBit) {
        this.separationBit = separationBit;
    }

    /**
     * Returns a copy of the stored AMF with the separation bit set for this domain.
     */
    public byte[] amf(byte[] storedAmf) {
        byte[] amf = storedAmf.clone();
        if (separationBit) {
            amf[0] = (byte) (amf[0] | SEPARATION_BIT);
        } else {
            amf[0] = (byte) (amf[0] & ~SEPARATION_BIT);
        }
        return amf;
    }
}
