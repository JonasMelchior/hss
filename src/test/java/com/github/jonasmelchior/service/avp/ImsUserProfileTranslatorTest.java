package com.github.jonasmelchior.service.avp;

import com.github.jonasmelchior.data.ImsPublicIdentity;
import com.github.jonasmelchior.data.ImsSubscription;
import com.github.jonasmelchior.data.InitialFilterCriterion;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.SchemaFactory;
import java.io.ByteArrayInputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ImsUserProfileTranslatorTest {
    static final String DOMAIN = "ims.mnc001.mcc001.3gppnetwork.org";
    static final String AS = "sip:mcx-as." + DOMAIN;

    @Test
    void aliceProfileIsSchemaValid() throws Exception {
        String xml = ImsUserProfileTranslator.toUserData(alice());

        validate(xml);
        assertTrue(xml.startsWith("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assertTrue(xml.contains("<IMSSubscription><PrivateID>001010000000001@" + DOMAIN + "</PrivateID>"));
        assertTrue(xml.contains("<PublicIdentity><Identity>sip:mcdata001@" + DOMAIN + "</Identity></PublicIdentity>"));
        assertTrue(xml.contains("<ApplicationServer><ServerName>" + AS + "</ServerName><DefaultHandling>0</DefaultHandling>"
                + "<Extension><IncludeRegisterRequest/></Extension></ApplicationServer>"));
        assertFalse(xml.contains("BarringIndication"));
        assertFalse(xml.contains("xmlns"));
    }

    @Test
    void triggerPointIsMethodAndSessionCaseInGroup0() throws Exception {
        Document doc = parse(ImsUserProfileTranslator.toUserData(alice()));

        Element trigger = (Element) doc.getElementsByTagName("TriggerPoint").item(0);
        assertEquals("0", text(trigger, "ConditionTypeCNF"));
        NodeList spts = trigger.getElementsByTagName("SPT");
        assertEquals(2, spts.getLength());
        assertEquals("0", text((Element) spts.item(0), "Group"));
        assertEquals("REGISTER", text((Element) spts.item(0), "Method"));
        assertEquals("0", text((Element) spts.item(1), "Group"));
        assertEquals("0", text((Element) spts.item(1), "SessionCase"));
    }

    @Test
    void sessionCaseSptOnlyWhenSet() throws Exception {
        ImsSubscription ims = alice();
        ims.initialFilterCriteria = List.of(new InitialFilterCriterion(3, "MESSAGE", null, AS, 1, false));

        String xml = ImsUserProfileTranslator.toUserData(ims);

        validate(xml);
        assertEquals(1, parse(xml).getElementsByTagName("SPT").getLength());
        assertFalse(xml.contains("SessionCase"));
        assertFalse(xml.contains("<Extension>"));
        assertTrue(xml.contains("<DefaultHandling>1</DefaultHandling>"));
    }

    @Test
    void barringIndicationOnlyForBarredIdentitiesAndBeforeIdentity() throws Exception {
        ImsSubscription ims = alice();
        ims.publicIdentities.add(new ImsPublicIdentity("sip:barred@" + DOMAIN, true));

        String xml = ImsUserProfileTranslator.toUserData(ims);

        validate(xml);
        NodeList identities = parse(xml).getElementsByTagName("PublicIdentity");
        assertEquals(2, identities.getLength());
        assertEquals(0, ((Element) identities.item(0)).getElementsByTagName("BarringIndication").getLength());
        assertTrue(xml.contains("<PublicIdentity><BarringIndication>1</BarringIndication><Identity>sip:barred@" + DOMAIN + "</Identity>"));
    }

    @Test
    void identitiesInListOrderAndCriteriaSortedByPriority() throws Exception {
        ImsSubscription ims = alice();
        ims.publicIdentities.add(new ImsPublicIdentity("sip:second@" + DOMAIN, false));
        ims.initialFilterCriteria = List.of(
                new InitialFilterCriterion(20, "MESSAGE", null, "sip:as20." + DOMAIN, 0, false),
                new InitialFilterCriterion(5, "REGISTER", 0, "sip:as5." + DOMAIN, 0, true),
                new InitialFilterCriterion(10, "INVITE", 1, "sip:as10." + DOMAIN, 1, false));

        String xml = ImsUserProfileTranslator.toUserData(ims);

        validate(xml);
        Document doc = parse(xml);
        NodeList identities = doc.getElementsByTagName("Identity");
        assertEquals("sip:mcdata001@" + DOMAIN, identities.item(0).getTextContent());
        assertEquals("sip:second@" + DOMAIN, identities.item(1).getTextContent());
        NodeList priorities = doc.getElementsByTagName("Priority");
        assertEquals("5", priorities.item(0).getTextContent());
        assertEquals("10", priorities.item(1).getTextContent());
        assertEquals("20", priorities.item(2).getTextContent());
    }

    @Test
    void escapesMarkup() throws Exception {
        ImsSubscription ims = alice();
        ims.initialFilterCriteria = List.of(new InitialFilterCriterion(0, "<A&B>", null, AS, 0, false));

        String xml = ImsUserProfileTranslator.toUserData(ims);

        validate(xml);
        assertTrue(xml.contains("<Method>&lt;A&amp;B&gt;</Method>"));
        assertEquals("<A&B>", text(parse(xml).getDocumentElement(), "Method"));
    }

    static ImsSubscription alice() {
        ImsSubscription ims = new ImsSubscription();
        ims.impi = "001010000000001@" + DOMAIN;
        ims.publicIdentities.add(new ImsPublicIdentity("sip:mcdata001@" + DOMAIN, false));
        ims.initialFilterCriteria.add(new InitialFilterCriterion(0, "REGISTER", 0, AS, 0, true));
        return ims;
    }

    static void validate(String xml) throws Exception {
        SchemaFactory factory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
        factory.newSchema(ImsUserProfileTranslatorTest.class.getResource("/cx/ts_129228v180000p_CxDataType_Rel18.xsd"))
                .newValidator()
                .validate(new StreamSource(new StringReader(xml)));
    }

    static Document parse(String xml) throws Exception {
        return DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }

    static String text(Element parent, String name) {
        return parent.getElementsByTagName(name).item(0).getTextContent();
    }
}
