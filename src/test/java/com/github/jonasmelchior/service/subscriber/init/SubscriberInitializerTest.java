package com.github.jonasmelchior.service.subscriber.init;

import com.github.jonasmelchior.data.ImsPublicIdentity;
import com.github.jonasmelchior.data.ImsSubscription;
import com.github.jonasmelchior.data.InitialFilterCriterion;
import com.github.jonasmelchior.data.Subscriber;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SubscriberInitializerTest {
    static final String DOMAIN = "ims.mnc001.mcc001.3gppnetwork.org";

    @Test
    void seedYieldsAliceAndBob() throws Exception {
        List<Subscriber> subscribers = SubscriberInitializer.readSubscribers(Files.readString(Path.of("subscriber1.json")));

        assertEquals(2, subscribers.size());
        assertSeed(subscribers.get(0), "001010000000001", "sip:mcdata001@" + DOMAIN,
                "465B5CE8B199B49FAA5F0A2EE238A6BC", "E8ED289DEBA952E4283B54E88E6183CA");
        assertSeed(subscribers.get(1), "001010000000002", "sip:mcdata002@" + DOMAIN,
                "0396EB317B6D1C36F19C1C84CD6FFD16", "C5D2E1C1A54A1A3EC8C9D79E1B3A0B51");
    }

    @Test
    void prepareImsCanonicalisesIdentities() {
        ImsSubscription ims = new ImsSubscription();
        ims.impi = "001010000000001@IMS.MNC001.MCC001.3GPPNETWORK.ORG";
        ims.publicIdentities.add(new ImsPublicIdentity("SIP:mcdata001@IMS.mnc001.mcc001.3gppnetwork.org;user=phone", false));

        SubscriberInitializer.prepareIms(ims);

        assertEquals("001010000000001@" + DOMAIN, ims.impi);
        assertEquals("sip:mcdata001@" + DOMAIN, ims.publicIdentities.get(0).impu);
    }

    @Test
    void prepareImsRejectsInvalidSubscription() {
        ImsSubscription ims = new ImsSubscription();
        ims.impi = "001010000000001@" + DOMAIN;
        ims.publicIdentities.add(new ImsPublicIdentity("tel:+4912345", false));

        assertThrows(IllegalArgumentException.class, () -> SubscriberInitializer.prepareIms(ims));
    }

    static void assertSeed(Subscriber subscriber, String imsi, String impu, String k, String opc) {
        assertEquals(imsi, subscriber.getImsi());
        assertEquals(k, subscriber.getK());
        assertEquals(opc, subscriber.getOpc());

        ImsSubscription ims = subscriber.getIms();
        assertNotNull(ims);
        SubscriberInitializer.prepareIms(ims);
        assertEquals(imsi + "@" + DOMAIN, ims.impi);
        assertEquals(ImsSubscription.RegistrationState.NOT_REGISTERED, ims.registrationState);
        assertNull(ims.scscfName);
        assertFalse(ims.authenticationPending);

        assertEquals(1, ims.publicIdentities.size());
        assertEquals(impu, ims.publicIdentities.get(0).impu);
        assertFalse(ims.publicIdentities.get(0).barred);

        assertEquals(1, ims.initialFilterCriteria.size());
        InitialFilterCriterion ifc = ims.initialFilterCriteria.get(0);
        assertEquals(0, ifc.priority);
        assertEquals("REGISTER", ifc.sipMethod);
        assertEquals(0, ifc.sessionCase);
        assertEquals("sip:mcx-as." + DOMAIN, ifc.serverName);
        assertEquals(0, ifc.defaultHandling);
        assertTrue(ifc.includeRegisterRequest);
    }
}
