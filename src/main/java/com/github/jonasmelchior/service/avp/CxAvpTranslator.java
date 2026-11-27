package com.github.jonasmelchior.service.avp;

import com.github.jonasmelchior.crypto.milenage.AuthenticationVector;
import org.jdiameter.api.Answer;
import org.jdiameter.api.AvpSet;
import org.jdiameter.api.Request;

import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Cx answers and grouped AVPs (TS 29.229 §6.3). Flags follow TS 29.229 Table 6.3.1: AVPs 600-626
 * and 633 carry M and V, AVPs from 628 on carry V only, base AVPs carry M only (RFC 6733 §4.5).
 */
public class CxAvpTranslator {
    public static final long VENDOR_ID_3GPP = 10415;

    // Base AVPs, RFC 6733
    public static final int USER_NAME = 1;
    public static final int AUTH_SESSION_STATE = 277;
    public static final int FAILED_AVP = 279;
    public static final int NO_STATE_MAINTAINED = 1;

    // Cx AVPs, TS 29.229 §6.3
    public static final int PUBLIC_IDENTITY = 601;
    public static final int SERVER_NAME = 602;
    public static final int SERVER_CAPABILITIES = 603;
    public static final int USER_DATA = 606;
    public static final int SIP_NUMBER_AUTH_ITEMS = 607;
    public static final int SIP_AUTHENTICATION_SCHEME = 608;
    public static final int SIP_AUTHENTICATE = 609;
    public static final int SIP_AUTHORIZATION = 610;
    public static final int SIP_AUTH_DATA_ITEM = 612;
    public static final int SERVER_ASSIGNMENT_TYPE = 614;
    public static final int CHARGING_INFORMATION = 618;
    public static final int PRIMARY_CHARGING_COLLECTION_FUNCTION_NAME = 621;
    public static final int USER_AUTHORIZATION_TYPE = 623;
    public static final int USER_DATA_ALREADY_AVAILABLE = 624;
    public static final int CONFIDENTIALITY_KEY = 625;
    public static final int INTEGRITY_KEY = 626;
    public static final int ORIGINATING_REQUEST = 633;

    // M and V for 600-626 and 633; the V bit follows from the vendor id
    private static final boolean CX_M = true;
    // P bit is never set (RFC 6733 §4.1)
    private static final boolean P = false;

    private CxAvpTranslator() {
    }

    /**
     * Answer with a base Result-Code (RFC 6733 §7.1). The Vendor-Specific-Application-Id is
     * copied from the request by jdiameter.
     */
    public static Answer resultAnswer(Request request, long resultCode) {
        Answer answer = request.createAnswer(resultCode);
        addAuthSessionState(answer.getAvps());
        return answer;
    }

    /**
     * Answer with a 3GPP Experimental-Result and no Result-Code (TS 29.229 §6.2).
     */
    public static Answer experimentalAnswer(Request request, long experimentalResultCode) {
        Answer answer = request.createAnswer(VENDOR_ID_3GPP, experimentalResultCode);
        addAuthSessionState(answer.getAvps());
        return answer;
    }

    public static void addUserName(AvpSet avps, String userName) {
        avps.addAvp(USER_NAME, userName, true, P, false);
    }

    public static void addPublicIdentity(AvpSet avps, String publicIdentity) {
        avps.addAvp(PUBLIC_IDENTITY, publicIdentity, VENDOR_ID_3GPP, CX_M, P, false);
    }

    public static void addServerName(AvpSet avps, String serverName) {
        avps.addAvp(SERVER_NAME, serverName, VENDOR_ID_3GPP, CX_M, P, false);
    }

    /**
     * Server-Capabilities with one Server-Name per S-CSCF name, in order of preference, and no
     * Mandatory- or Optional-Capability (TS 29.229 §6.3.4, TS 29.228 §6.7).
     */
    public static void addServerCapabilities(AvpSet avps, List<String> serverNames) {
        AvpSet capabilities = avps.addGroupedAvp(SERVER_CAPABILITIES, VENDOR_ID_3GPP, CX_M, P);
        for (String serverName : serverNames) {
            addServerName(capabilities, serverName);
        }
    }

    public static void addUserData(AvpSet avps, String userData) {
        avps.addAvp(USER_DATA, userData.getBytes(StandardCharsets.UTF_8), VENDOR_ID_3GPP, CX_M, P);
    }

    public static void addChargingInformation(AvpSet avps, String primaryChargingCollectionFunctionName) {
        AvpSet chargingInformation = avps.addGroupedAvp(CHARGING_INFORMATION, VENDOR_ID_3GPP, CX_M, P);
        chargingInformation.addAvp(PRIMARY_CHARGING_COLLECTION_FUNCTION_NAME, primaryChargingCollectionFunctionName, VENDOR_ID_3GPP, CX_M, P, false);
    }

    /**
     * SIP-Number-Auth-Items 1 and one SIP-Auth-Data-Item with an IMS AKA vector
     * (TS 29.229 §6.3.8-6.3.13, TS 33.203 §6.1). SIP-Authorization is the raw XRES (RFC 3310 §3.4).
     */
    public static void addAuthenticationVector(AvpSet avps, String scheme, AuthenticationVector vector) {
        avps.addAvp(SIP_NUMBER_AUTH_ITEMS, 1L, VENDOR_ID_3GPP, CX_M, P, true);
        AvpSet item = avps.addGroupedAvp(SIP_AUTH_DATA_ITEM, VENDOR_ID_3GPP, CX_M, P);
        item.addAvp(SIP_AUTHENTICATION_SCHEME, scheme, VENDOR_ID_3GPP, CX_M, P, false);
        item.addAvp(SIP_AUTHENTICATE, concat(vector.rand(), vector.autn()), VENDOR_ID_3GPP, CX_M, P);
        item.addAvp(SIP_AUTHORIZATION, vector.xres(), VENDOR_ID_3GPP, CX_M, P);
        item.addAvp(CONFIDENTIALITY_KEY, vector.ck(), VENDOR_ID_3GPP, CX_M, P);
        item.addAvp(INTEGRITY_KEY, vector.ik(), VENDOR_ID_3GPP, CX_M, P);
    }

    private static void addAuthSessionState(AvpSet avps) {
        avps.addAvp(AUTH_SESSION_STATE, NO_STATE_MAINTAINED, true, P);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }
}
