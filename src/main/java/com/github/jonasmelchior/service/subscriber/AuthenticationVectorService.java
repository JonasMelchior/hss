package com.github.jonasmelchior.service.subscriber;

import com.github.jonasmelchior.crypto.milenage.AuthenticationVector;
import com.github.jonasmelchior.crypto.milenage.Domain;
import com.github.jonasmelchior.crypto.milenage.MilenageCrypto;
import com.github.jonasmelchior.crypto.milenage.MilenageKeyDecodingException;
import com.github.jonasmelchior.data.Subscriber;
import io.quarkus.logging.Log;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.util.OptionalLong;

/**
 * AuC state of a subscriber: SQN_HE management and re-synchronisation (TS 33.102 §6.3, Annex C).
 * SQN = SEQ || IND, profile 2 (C.1.1.2) with a cyclic IND (C.3.2, C.3.4).
 * Both methods expect a subscriber locked by {@link SubscriberService#getSubscriberForUpdate};
 * the caller's transaction persists the updated SQN.
 */
@ApplicationScoped
public class AuthenticationVectorService {
    static final int IND_BITS = 5;
    static final long IND_MASK = (1L << IND_BITS) - 1;
    static final long MAX_SEQ = (1L << (48 - IND_BITS)) - 1;
    private static final int AMF_LENGTH = 2;

    private final long sqnDelta;

    @Inject
    public AuthenticationVectorService(@ConfigProperty(name = "hss.auc.sqn-delta") long sqnDelta) {
        this.sqnDelta = sqnDelta;
    }

    public AuthenticationVector nextVector(Subscriber subscriber, Domain domain) throws MilenageKeyDecodingException {
        MilenageCrypto milenageCrypto = new MilenageCrypto(subscriber.getK(), subscriber.getOpc());
        byte[] amf = domain.amf(decodeAmf(subscriber.getAmf()));

        long sqn = next(subscriber.getSqn());
        subscriber.setSqn(sqn);
        return milenageCrypto.generateVector(sqn, amf);
    }

    /**
     * TS 33.102 §6.3.5 steps 1-5. Returns false if MAC-S is invalid or SQN_MS cannot be advanced.
     */
    public boolean resynchronise(Subscriber subscriber, byte[] rand, byte[] auts) throws MilenageKeyDecodingException {
        MilenageCrypto milenageCrypto = new MilenageCrypto(subscriber.getK(), subscriber.getOpc());
        long sqnMs = milenageCrypto.recoverSqnMs(rand, auts);
        long seqMs = seq(sqnMs);
        long seqNext = seq(subscriber.getSqn()) + 1;

        if (seqNext > seqMs && seqNext - seqMs <= sqnDelta) {
            Log.infof("Re-synchronisation for IMSI %s: SQN_HE in range, unchanged", subscriber.getImsi());
            return true;
        } else {
            OptionalLong verified = milenageCrypto.verifyAuts(rand, auts);
            if (verified.isEmpty()) {
                Log.warnf("Re-synchronisation for IMSI %s: MAC-S verification failed, possible attack", subscriber.getImsi());
                return false;
            } else if (seqMs >= MAX_SEQ) {
                Log.warnf("Re-synchronisation for IMSI %s: SQN_MS %d cannot be advanced without wrapping", subscriber.getImsi(), sqnMs);
                return false;
            } else {
                Log.infof("Re-synchronisation for IMSI %s: SQN_HE reset to SQN_MS", subscriber.getImsi());
                subscriber.setSqn(sqnMs);
                return true;
            }
        }
    }

    /**
     * next(SQN) = (SEQ + 1) || ((IND + 1) mod 32), TS 33.102 C.3.2.
     */
    static long next(long sqn) {
        long seq = seq(sqn);
        if (seq >= MAX_SEQ) {
            throw new IllegalStateException("SEQ would exceed 48-bit SQN");
        }
        long ind = ((sqn & IND_MASK) + 1) & IND_MASK;
        return ((seq + 1) << IND_BITS) | ind;
    }

    static long seq(long sqn) {
        return sqn >>> IND_BITS;
    }

    private static byte[] decodeAmf(String amf) throws MilenageKeyDecodingException {
        byte[] amfBytes;
        try {
            amfBytes = Hex.decodeHex(amf);
        } catch (DecoderException e) {
            throw new MilenageKeyDecodingException("Failed to decode AMF: " + e.getMessage());
        }
        if (amfBytes.length != AMF_LENGTH) {
            throw new MilenageKeyDecodingException("AMF must be " + AMF_LENGTH + " octets");
        }
        return amfBytes;
    }
}
