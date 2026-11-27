package com.github.jonasmelchior.service.subscriber;

import com.github.jonasmelchior.data.ImsPublicIdentity;
import com.github.jonasmelchior.data.ImsSubscription;
import com.github.jonasmelchior.data.InitialFilterCriterion;
import com.github.jonasmelchior.data.ServerCapabilitySet;

import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Canonical form and provisioning rules of IMS identities.
 */
public final class ImsIdentities {

    private ImsIdentities() {
    }

    /**
     * Canonical form of provisioned identities, used in every lookup and for Server-Name comparison.
     * <ul>
     *     <li>sip:/sips: URI: lowercase scheme and host, drop URI parameters (incl. {@code ;user=phone})
     *     and headers, keep the user part (RFC 3261 §19.1.4).</li>
     *     <li>IMPI (NAI {@code user@realm}): lowercase the realm (TS 23.003 §13.3).</li>
     *     <li>Other schemes are returned unchanged, so lookups miss.</li>
     * </ul>
     */
    public static String canonical(String identity) {
        if (identity == null) {
            return null;
        }
        String scheme = scheme(identity);
        if (scheme == null) {
            int at = identity.lastIndexOf('@');
            if (at >= 0) {
                return identity.substring(0, at + 1) + identity.substring(at + 1).toLowerCase(Locale.ROOT);
            } else {
                return identity;
            }
        } else if (scheme.equals("sip") || scheme.equals("sips")) {
            String rest = identity.substring(scheme.length() + 1);
            // The user part may contain ';' and '?', so parameters and headers are cut after the '@'
            int at = rest.lastIndexOf('@');
            String user;
            String hostPort;
            if (at >= 0) {
                user = rest.substring(0, at + 1);
                hostPort = rest.substring(at + 1);
            } else {
                user = "";
                hostPort = rest;
            }
            int end = indexOfAny(hostPort, ";?");
            if (end >= 0) {
                hostPort = hostPort.substring(0, end);
            }
            return scheme + ":" + user + hostPort.toLowerCase(Locale.ROOT);
        } else {
            return identity;
        }
    }

    /**
     * Checks the provisioned IMS subscription and throws {@link IllegalArgumentException} with the
     * first rule that is violated (TS 23.228 §4.3.3.2, TS 29.228 §6.1.1, §B.2.2, TS 23.003 §13.4).
     */
    public static void validate(ImsSubscription ims) {
        if (ims.impi == null || ims.impi.isBlank()) {
            throw new IllegalArgumentException("IMS subscription has no IMPI");
        }
        if (ims.publicIdentities == null || ims.publicIdentities.isEmpty()) {
            throw new IllegalArgumentException("IMPI " + ims.impi + " has no IMPU");
        }
        boolean anyNotBarred = false;
        for (ImsPublicIdentity identity : ims.publicIdentities) {
            if (identity.impu == null || !identity.impu.startsWith("sip:")) {
                throw new IllegalArgumentException("IMPU " + identity.impu + " of IMPI " + ims.impi + " is not a sip: URI");
            }
            if (!identity.barred) {
                anyNotBarred = true;
            }
        }
        if (!anyNotBarred) {
            throw new IllegalArgumentException("All IMPUs of IMPI " + ims.impi + " are barred");
        }
        if (ims.initialFilterCriteria != null) {
            Set<Integer> priorities = new HashSet<>();
            for (InitialFilterCriterion ifc : ims.initialFilterCriteria) {
                if (ifc.priority < 0) {
                    throw new IllegalArgumentException("iFC priority " + ifc.priority + " of IMPI " + ims.impi + " is negative");
                }
                if (!priorities.add(ifc.priority)) {
                    throw new IllegalArgumentException("iFC priority " + ifc.priority + " of IMPI " + ims.impi + " is not unique");
                }
                if (ifc.sipMethod == null || ifc.sipMethod.isBlank()) {
                    throw new IllegalArgumentException("iFC priority " + ifc.priority + " of IMPI " + ims.impi + " has no SIP method");
                }
                if (ifc.serverName == null || ifc.serverName.isBlank()) {
                    throw new IllegalArgumentException("iFC priority " + ifc.priority + " of IMPI " + ims.impi + " has no server name");
                }
                if (ifc.defaultHandling != 0 && ifc.defaultHandling != 1) {
                    throw new IllegalArgumentException("iFC priority " + ifc.priority + " of IMPI " + ims.impi + " has DefaultHandling " + ifc.defaultHandling);
                }
                if (ifc.sessionCase != null && (ifc.sessionCase < 0 || ifc.sessionCase > 4)) {
                    throw new IllegalArgumentException("iFC priority " + ifc.priority + " of IMPI " + ims.impi + " has SessionCase " + ifc.sessionCase);
                }
            }
        }
    }

    /**
     * Checks that every S-CSCF name of the set is a sip: or sips: URI (TS 29.229 §6.3.3) and throws
     * {@link IllegalArgumentException} for the first one that is not.
     */
    public static void validate(ServerCapabilitySet set) {
        for (String serverName : set.serverNames) {
            if (serverName == null || serverName.isBlank()
                    || !(serverName.startsWith("sip:") || serverName.startsWith("sips:"))) {
                throw new IllegalArgumentException("Server name " + serverName + " of server capability set " + set.name + " is not a sip: or sips: URI");
            }
        }
    }

    // URI scheme (lowercase) when the identity starts with "<scheme>:" before any '@', else null
    private static String scheme(String value) {
        int colon = value.indexOf(':');
        if (colon <= 0) {
            return null;
        }
        int at = value.indexOf('@');
        if (at >= 0 && at < colon) {
            return null;
        }
        String scheme = value.substring(0, colon);
        if (!Character.isLetter(scheme.charAt(0))) {
            return null;
        }
        for (char c : scheme.toCharArray()) {
            if (!Character.isLetterOrDigit(c) && c != '+' && c != '-' && c != '.') {
                return null;
            }
        }
        return scheme.toLowerCase(Locale.ROOT);
    }

    private static int indexOfAny(String value, String chars) {
        for (int i = 0; i < value.length(); i++) {
            if (chars.indexOf(value.charAt(i)) >= 0) {
                return i;
            }
        }
        return -1;
    }
}
