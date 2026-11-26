package com.github.jonasmelchior.service.subscriber;

import com.github.jonasmelchior.data.ImsPublicIdentity;
import com.github.jonasmelchior.data.ImsSubscription;
import com.github.jonasmelchior.data.InitialFilterCriterion;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ImsIdentitiesTest {
    static final String DOMAIN = "ims.mnc001.mcc001.3gppnetwork.org";

    @Test
    void canonicalLowercasesSchemeAndHostButNotUser() {
        assertEquals("sip:McData001@" + DOMAIN, ImsIdentities.canonical("SIP:McData001@IMS.MNC001.mcc001.3GPPNETWORK.org"));
        assertEquals("sips:alice@example.com", ImsIdentities.canonical("SiPs:alice@Example.COM"));
        assertEquals("sip:scscf." + DOMAIN, ImsIdentities.canonical("sip:SCSCF." + DOMAIN.toUpperCase()));
    }

    @Test
    void canonicalDropsParametersAndHeadersButKeepsPort() {
        assertEquals("sip:+4912345@" + DOMAIN, ImsIdentities.canonical("sip:+4912345@" + DOMAIN + ";user=phone"));
        assertEquals("sip:alice@example.com:5060", ImsIdentities.canonical("sip:alice@Example.com:5060;transport=tcp;lr?subject=x"));
        assertEquals("sip:scscf.example.com:6060", ImsIdentities.canonical("sip:scscf.example.com:6060;transport=tcp"));
    }

    @Test
    void canonicalKeepsUserParameters() {
        assertEquals("sip:+123;phone-context=example.com@example.com",
                ImsIdentities.canonical("sip:+123;phone-context=example.com@EXAMPLE.com;user=phone"));
    }

    @Test
    void canonicalLowercasesImpiRealmOnly() {
        assertEquals("001010000000001@" + DOMAIN, ImsIdentities.canonical("001010000000001@IMS.mnc001.MCC001.3gppnetwork.org"));
        assertEquals("Alice@example.com", ImsIdentities.canonical("Alice@Example.Com"));
    }

    @Test
    void canonicalLeavesOtherSchemesUnchanged() {
        assertEquals("tel:+4912345;phone-context=X", ImsIdentities.canonical("tel:+4912345;phone-context=X"));
        assertEquals("TEL:+4912345", ImsIdentities.canonical("TEL:+4912345"));
        assertNull(ImsIdentities.canonical(null));
    }

    @Test
    void validAcceptsSeedLikeSubscription() {
        assertDoesNotThrow(() -> ImsIdentities.validate(valid()));
    }

    @Test
    void validateRejectsMissingImpi() {
        ImsSubscription ims = valid();
        ims.impi = " ";
        assertThrows(IllegalArgumentException.class, () -> ImsIdentities.validate(ims));
    }

    @Test
    void validateRejectsNoImpu() {
        ImsSubscription ims = valid();
        ims.publicIdentities.clear();
        assertThrows(IllegalArgumentException.class, () -> ImsIdentities.validate(ims));
    }

    @Test
    void validateRejectsTelImpu() {
        ImsSubscription ims = valid();
        ims.publicIdentities.add(new ImsPublicIdentity("tel:+4912345", false));
        assertThrows(IllegalArgumentException.class, () -> ImsIdentities.validate(ims));
    }

    @Test
    void validateRejectsSipsImpu() {
        ImsSubscription ims = valid();
        ims.publicIdentities.get(0).impu = "sips:mcdata001@" + DOMAIN;
        assertThrows(IllegalArgumentException.class, () -> ImsIdentities.validate(ims));
    }

    @Test
    void validateRejectsAllImpusBarred() {
        ImsSubscription ims = valid();
        ims.publicIdentities.get(0).barred = true;
        assertThrows(IllegalArgumentException.class, () -> ImsIdentities.validate(ims));

        ims.publicIdentities.add(new ImsPublicIdentity("sip:other@" + DOMAIN, false));
        assertDoesNotThrow(() -> ImsIdentities.validate(ims));
    }

    @Test
    void validateRejectsDuplicatePriority() {
        ImsSubscription ims = valid();
        ims.initialFilterCriteria.add(new InitialFilterCriterion(0, "MESSAGE", null, "sip:as." + DOMAIN, 0, false));
        assertThrows(IllegalArgumentException.class, () -> ImsIdentities.validate(ims));
    }

    @Test
    void validateRejectsNegativePriority() {
        ImsSubscription ims = valid();
        ims.initialFilterCriteria.get(0).priority = -1;
        assertThrows(IllegalArgumentException.class, () -> ImsIdentities.validate(ims));
    }

    @Test
    void validateRejectsDefaultHandlingOutOfRange() {
        ImsSubscription ims = valid();
        ims.initialFilterCriteria.get(0).defaultHandling = 2;
        assertThrows(IllegalArgumentException.class, () -> ImsIdentities.validate(ims));

        ims.initialFilterCriteria.get(0).defaultHandling = 1;
        assertDoesNotThrow(() -> ImsIdentities.validate(ims));
    }

    @Test
    void validateRejectsSessionCaseOutOfRange() {
        ImsSubscription ims = valid();
        ims.initialFilterCriteria.get(0).sessionCase = 5;
        assertThrows(IllegalArgumentException.class, () -> ImsIdentities.validate(ims));

        ims.initialFilterCriteria.get(0).sessionCase = -1;
        assertThrows(IllegalArgumentException.class, () -> ImsIdentities.validate(ims));

        ims.initialFilterCriteria.get(0).sessionCase = 4;
        assertDoesNotThrow(() -> ImsIdentities.validate(ims));

        ims.initialFilterCriteria.get(0).sessionCase = null;
        assertDoesNotThrow(() -> ImsIdentities.validate(ims));
    }

    @Test
    void validateRejectsMissingMethodOrServerName() {
        ImsSubscription ims = valid();
        ims.initialFilterCriteria.get(0).sipMethod = null;
        assertThrows(IllegalArgumentException.class, () -> ImsIdentities.validate(ims));

        ImsSubscription other = valid();
        other.initialFilterCriteria.get(0).serverName = "";
        assertThrows(IllegalArgumentException.class, () -> ImsIdentities.validate(other));
    }

    static ImsSubscription valid() {
        ImsSubscription ims = new ImsSubscription();
        ims.impi = "001010000000001@" + DOMAIN;
        ims.publicIdentities.add(new ImsPublicIdentity("sip:mcdata001@" + DOMAIN, false));
        ims.initialFilterCriteria.add(new InitialFilterCriterion(0, "REGISTER", 0, "sip:mcx-as." + DOMAIN, 0, true));
        return ims;
    }
}
