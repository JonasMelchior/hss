package com.github.jonasmelchior.service.avp;

import com.github.jonasmelchior.data.ImsPublicIdentity;
import com.github.jonasmelchior.data.ImsSubscription;
import com.github.jonasmelchior.data.InitialFilterCriterion;

import javax.xml.stream.XMLOutputFactory;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamWriter;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Builds the Cx User-Data (AVP 606) user profile XML, TS 29.228 Annex B and E (CxDataType XSD).
 * No namespace, elements in xs:sequence order, booleans as 0/1. Must run inside the transaction
 * that loaded the subscription, since its collections are lazy.
 */
public class ImsUserProfileTranslator {

    private ImsUserProfileTranslator() {
    }

    public static String toUserData(ImsSubscription ims) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            XMLStreamWriter xml = XMLOutputFactory.newInstance().createXMLStreamWriter(out, "UTF-8");
            xml.writeStartDocument("UTF-8", "1.0");
            xml.writeStartElement("IMSSubscription");
            element(xml, "PrivateID", ims.impi);

            // One service profile with the whole implicit registration set
            xml.writeStartElement("ServiceProfile");
            for (ImsPublicIdentity identity : ims.publicIdentities) {
                xml.writeStartElement("PublicIdentity");
                if (identity.barred) {
                    element(xml, "BarringIndication", "1");
                }
                element(xml, "Identity", identity.impu);
                xml.writeEndElement();
            }

            // Kamailio evaluates iFCs in document order, so write them by priority
            List<InitialFilterCriterion> criteria = new ArrayList<>(ims.initialFilterCriteria);
            criteria.sort(Comparator.comparingInt(ifc -> ifc.priority));
            for (InitialFilterCriterion ifc : criteria) {
                writeInitialFilterCriteria(xml, ifc);
            }
            xml.writeEndElement(); // ServiceProfile

            xml.writeEndElement(); // IMSSubscription
            xml.writeEndDocument();
            xml.close();
        } catch (XMLStreamException e) {
            throw new IllegalStateException("Failed to build the user profile of IMPI " + ims.impi, e);
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static void writeInitialFilterCriteria(XMLStreamWriter xml, InitialFilterCriterion ifc) throws XMLStreamException {
        xml.writeStartElement("InitialFilterCriteria");
        element(xml, "Priority", Integer.toString(ifc.priority));

        // Method SPT, AND-ed with a SessionCase SPT in the same group when set
        xml.writeStartElement("TriggerPoint");
        element(xml, "ConditionTypeCNF", "0");
        xml.writeStartElement("SPT");
        element(xml, "Group", "0");
        element(xml, "Method", ifc.sipMethod);
        xml.writeEndElement();
        if (ifc.sessionCase != null) {
            xml.writeStartElement("SPT");
            element(xml, "Group", "0");
            element(xml, "SessionCase", Integer.toString(ifc.sessionCase));
            xml.writeEndElement();
        }
        xml.writeEndElement(); // TriggerPoint

        xml.writeStartElement("ApplicationServer");
        element(xml, "ServerName", ifc.serverName);
        element(xml, "DefaultHandling", Integer.toString(ifc.defaultHandling));
        if (ifc.includeRegisterRequest) {
            xml.writeStartElement("Extension");
            xml.writeEmptyElement("IncludeRegisterRequest");
            xml.writeEndElement();
        }
        xml.writeEndElement(); // ApplicationServer

        xml.writeEndElement(); // InitialFilterCriteria
    }

    private static void element(XMLStreamWriter xml, String name, String value) throws XMLStreamException {
        xml.writeStartElement(name);
        xml.writeCharacters(value);
        xml.writeEndElement();
    }
}
