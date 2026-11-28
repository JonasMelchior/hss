package com.github.jonasmelchior.service.cx;

import com.github.jonasmelchior.crypto.milenage.AuthenticationVector;
import com.github.jonasmelchior.crypto.milenage.Domain;
import com.github.jonasmelchior.crypto.milenage.MilenageKeyDecodingException;
import com.github.jonasmelchior.data.ImsPublicIdentity;
import com.github.jonasmelchior.data.ImsSubscription;
import com.github.jonasmelchior.data.ImsSubscription.RegistrationState;
import com.github.jonasmelchior.data.ServerCapabilitySet;
import com.github.jonasmelchior.data.Subscriber;
import com.github.jonasmelchior.service.avp.CxAvpTranslator;
import com.github.jonasmelchior.service.avp.ImsUserProfileTranslator;
import com.github.jonasmelchior.service.subscriber.AuthenticationVectorService;
import com.github.jonasmelchior.service.subscriber.ImsIdentities;
import com.github.jonasmelchior.service.subscriber.SubscriberService;
import io.quarkus.logging.Log;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jdiameter.api.*;
import org.jdiameter.api.app.AppAnswerEvent;
import org.jdiameter.api.app.AppRequestEvent;
import org.jdiameter.api.app.AppSession;
import org.jdiameter.api.cxdx.ServerCxDxSession;
import org.jdiameter.api.cxdx.ServerCxDxSessionListener;
import org.jdiameter.api.cxdx.events.*;
import org.jdiameter.client.api.ISessionFactory;
import org.jdiameter.common.impl.app.cxdx.CxDxSessionFactoryImpl;
import org.jdiameter.common.impl.app.cxdx.JLocationInfoAnswerImpl;
import org.jdiameter.common.impl.app.cxdx.JMultimediaAuthAnswerImpl;
import org.jdiameter.common.impl.app.cxdx.JServerAssignmentAnswerImpl;
import org.jdiameter.common.impl.app.cxdx.JUserAuthorizationAnswerImpl;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import static com.github.jonasmelchior.service.avp.CxAvpTranslator.*;

/**
 * Cx server (TS 29.228 §6.1-6.3, TS 29.229): UAR, MAR, SAR and LIR from the I-CSCF and S-CSCF.
 * Registration state, S-CSCF name and authentication pending apply to the whole implicit
 * registration set of an {@link ImsSubscription}.
 */
@ApplicationScoped
public class CxService implements ServerCxDxSessionListener {
    // Experimental-Result-Code values, TS 29.229 §6.2
    static final long DIAMETER_FIRST_REGISTRATION = 2001;
    static final long DIAMETER_SUBSEQUENT_REGISTRATION = 2002;
    static final long DIAMETER_UNREGISTERED_SERVICE = 2003;
    static final long DIAMETER_ERROR_USER_UNKNOWN = 5001;
    static final long DIAMETER_ERROR_IDENTITIES_DONT_MATCH = 5002;
    static final long DIAMETER_ERROR_IDENTITY_NOT_REGISTERED = 5003;
    static final long DIAMETER_ERROR_IDENTITY_ALREADY_REGISTERED = 5005;
    static final long DIAMETER_ERROR_AUTH_SCHEME_NOT_SUPPORTED = 5006;

    // User-Authorization-Type, TS 29.229 §6.3.24
    static final int REGISTRATION = 0;
    static final int DE_REGISTRATION = 1;
    static final int REGISTRATION_AND_CAPABILITIES = 2;

    // Server-Assignment-Type, TS 29.229 §6.3.15
    static final int NO_ASSIGNMENT = 0;
    static final int SAR_REGISTRATION = 1;
    static final int RE_REGISTRATION = 2;
    static final int UNREGISTERED_USER = 3;
    static final int TIMEOUT_DEREGISTRATION = 4;
    static final int USER_DEREGISTRATION = 5;
    static final int TIMEOUT_DEREGISTRATION_STORE_SERVER_NAME = 6;
    static final int USER_DEREGISTRATION_STORE_SERVER_NAME = 7;
    static final int ADMINISTRATIVE_DEREGISTRATION = 8;
    static final int AUTHENTICATION_FAILURE = 9;
    static final int AUTHENTICATION_TIMEOUT = 10;
    static final int DEREGISTRATION_TOO_MUCH_DATA = 11;
    // Types for which only one Public-Identity may be present, TS 29.228 Table 6.1.2.1
    private static final Set<Integer> SINGLE_IDENTITY_TYPES = Set.of(
            NO_ASSIGNMENT, SAR_REGISTRATION, RE_REGISTRATION, UNREGISTERED_USER,
            AUTHENTICATION_FAILURE, AUTHENTICATION_TIMEOUT,
            12, 13, 14); // AAA_USER_DATA_REQUEST, PGW_UPDATE, RESTORATION

    // User-Data-Already-Available, TS 29.229 §6.3.26
    static final int USER_DATA_ALREADY_AVAILABLE_TRUE = 1;

    static final String DIGEST_AKAV1_MD5 = "Digest-AKAv1-MD5";
    private static final int RAND_LENGTH = 16;
    // RAND || AUTS, TS 29.229 §6.3.11
    private static final int RESYNCHRONIZATION_LENGTH = 30;

    @Inject
    SubscriberService subscriberService;
    @Inject
    AuthenticationVectorService authenticationVectorService;
    @ConfigProperty(name = "hss.cx.charging.primary-ccf")
    String primaryChargingCollectionFunction;

    private ISessionFactory sessionFactory;

    /**
     * Registers the CxDx session factory with this service as server listener, as quarkus-jdiameter's
     * interceptor does for a ServerCxDxSessionListener.
     */
    public void registerSessionFactory(ISessionFactory sessionFactory) {
        this.sessionFactory = sessionFactory;
        CxDxSessionFactoryImpl factory = new CxDxSessionFactoryImpl(sessionFactory);
        sessionFactory.registerAppFacory(ServerCxDxSession.class, factory);
        factory.setServerSessionListener(this);
    }

    /**
     * Creates the server session for the request and lets it process the request, as
     * quarkus-jdiameter's listener does.
     */
    public Answer processRequest(Request request) {
        try {
            ApplicationId applicationId;
            List<ApplicationId> applicationIds = request.getApplicationIdAvps();
            if (applicationIds.isEmpty()) {
                applicationId = null;
            } else {
                applicationId = applicationIds.getFirst();
            }
            ServerCxDxSession session = sessionFactory.getNewAppSession(request.getSessionId(), applicationId, ServerCxDxSession.class, Collections.emptyList());
            return ((NetworkReqListener) session).processRequest(request);
        } catch (InternalException e) {
            Log.error("Failure handling Cx request", e);
            return null;
        }
    }

    @Override
    public void doOtherEvent(AppSession session, AppRequestEvent request, AppAnswerEvent answer) throws InternalException, IllegalDiameterStateException, RouteException, OverloadException {

    }

    @Transactional
    @Override
    public void doUserAuthorizationRequest(ServerCxDxSession session, JUserAuthorizationRequest request) throws InternalException, IllegalDiameterStateException, RouteException, OverloadException {
        logReceived("UAR", request);
        Request message = (Request) request.getMessage();
        Answer answer;
        try {
            answer = userAuthorization(message);
        } catch (MissingAvpException e) {
            answer = e.answer(message);
        } catch (AvpDataException | IllegalArgumentException e) {
            Log.error("Couldn't process UAR: " + e);
            answer = resultAnswer(message, ResultCode.UNABLE_TO_COMPLY);
        }
        session.sendUserAuthorizationAnswer(new JUserAuthorizationAnswerImpl(answer));
    }

    @Transactional
    @Override
    public void doMultimediaAuthRequest(ServerCxDxSession session, JMultimediaAuthRequest request) throws InternalException, IllegalDiameterStateException, RouteException, OverloadException {
        logReceived("MAR", request);
        Request message = (Request) request.getMessage();
        Answer answer;
        try {
            answer = multimediaAuth(message);
        } catch (MissingAvpException e) {
            answer = e.answer(message);
        } catch (AvpDataException | MilenageKeyDecodingException | IllegalArgumentException | IllegalStateException e) {
            Log.error("Couldn't process MAR: " + e);
            answer = resultAnswer(message, ResultCode.UNABLE_TO_COMPLY);
        }
        session.sendMultimediaAuthAnswer(new JMultimediaAuthAnswerImpl(answer));
    }

    @Transactional
    @Override
    public void doServerAssignmentRequest(ServerCxDxSession session, JServerAssignmentRequest request) throws InternalException, IllegalDiameterStateException, RouteException, OverloadException {
        logReceived("SAR", request);
        Request message = (Request) request.getMessage();
        Answer answer;
        try {
            answer = serverAssignment(message);
        } catch (MissingAvpException e) {
            answer = e.answer(message);
        } catch (AvpDataException | IllegalStateException e) {
            Log.error("Couldn't process SAR: " + e);
            answer = resultAnswer(message, ResultCode.UNABLE_TO_COMPLY);
        }
        session.sendServerAssignmentAnswer(new JServerAssignmentAnswerImpl(answer));
    }

    @Transactional
    @Override
    public void doLocationInformationRequest(ServerCxDxSession session, JLocationInfoRequest request) throws InternalException, IllegalDiameterStateException, RouteException, OverloadException {
        logReceived("LIR", request);
        Request message = (Request) request.getMessage();
        Answer answer;
        try {
            answer = locationInformation(message);
        } catch (MissingAvpException e) {
            answer = e.answer(message);
        } catch (AvpDataException | IllegalArgumentException e) {
            Log.error("Couldn't process LIR: " + e);
            answer = resultAnswer(message, ResultCode.UNABLE_TO_COMPLY);
        }
        session.sendLocationInformationAnswer(new JLocationInfoAnswerImpl(answer));
    }

    @Override
    public void doRegistrationTerminationAnswer(ServerCxDxSession session, JRegistrationTerminationRequest request, JRegistrationTerminationAnswer answer) throws InternalException, IllegalDiameterStateException, RouteException, OverloadException {

    }

    @Override
    public void doPushProfileAnswer(ServerCxDxSession session, JPushProfileRequest request, JPushProfileAnswer answer) throws InternalException, IllegalDiameterStateException, RouteException, OverloadException {

    }

    // TS 29.228 §6.1.1.1
    private Answer userAuthorization(Request request) throws AvpDataException, MissingAvpException {
        AvpSet avps = request.getAvps();
        String impi = requiredString(avps, USER_NAME, 0);
        String impu = requiredString(avps, PUBLIC_IDENTITY, VENDOR_ID_3GPP);
        // Absent means REGISTRATION, TS 29.229 §6.3.24
        int type = REGISTRATION;
        Avp typeAvp = avps.getAvp(USER_AUTHORIZATION_TYPE, VENDOR_ID_3GPP);
        if (typeAvp != null) {
            type = typeAvp.getInteger32();
        }

        Subscriber subscriber = subscriberService.getSubscriberByImpi(impi);
        Long identityError = checkIdentities(subscriber, List.of(impu));
        if (identityError != null) {
            Log.infof("UAR for IMPI %s and IMPU %s refused with %d", impi, impu, identityError);
            return experimentalAnswer(request, identityError);
        }
        ImsSubscription ims = subscriber.ims;

        boolean allBarred = true;
        for (ImsPublicIdentity identity : ims.publicIdentities) {
            if (!identity.barred) {
                allBarred = false;
            }
        }
        if (allBarred) {
            return resultAnswer(request, ResultCode.AUTHORIZATION_REJECTED);
        }

        Answer answer;
        if (type == REGISTRATION) {
            // A stored name means REGISTERED, UNREGISTERED or authentication pending
            if (ims.scscfName != null) {
                answer = experimentalAnswer(request, DIAMETER_SUBSEQUENT_REGISTRATION);
                addServerName(answer.getAvps(), ims.scscfName);
            } else {
                answer = experimentalAnswer(request, DIAMETER_FIRST_REGISTRATION);
                addServerCapabilities(answer.getAvps(), ims);
            }
        } else if (type == DE_REGISTRATION) {
            if ((isRegisteredOrUnregistered(ims) || ims.authenticationPending) && ims.scscfName != null) {
                answer = resultAnswer(request, ResultCode.SUCCESS);
                addServerName(answer.getAvps(), ims.scscfName);
            } else {
                answer = experimentalAnswer(request, DIAMETER_ERROR_IDENTITY_NOT_REGISTERED);
            }
        } else if (type == REGISTRATION_AND_CAPABILITIES) {
            // Plain DIAMETER_SUCCESS with capabilities, TS 29.228 §6.1.1.1 step 5
            answer = resultAnswer(request, ResultCode.SUCCESS);
            addServerCapabilities(answer.getAvps(), ims);
        } else {
            answer = invalidAvpValue(request, typeAvp);
        }
        return answer;
    }

    // TS 29.228 §6.3.1, TS 29.229 §6.1.7
    private Answer multimediaAuth(Request request) throws AvpDataException, MissingAvpException, MilenageKeyDecodingException {
        AvpSet avps = request.getAvps();
        String impi = requiredString(avps, USER_NAME, 0);
        String impu = requiredString(avps, PUBLIC_IDENTITY, VENDOR_ID_3GPP);
        String serverName = requiredString(avps, SERVER_NAME, VENDOR_ID_3GPP);
        Avp authDataItem = required(avps, SIP_AUTH_DATA_ITEM, VENDOR_ID_3GPP);
        AvpSet item = authDataItem.getGrouped();
        Avp schemeAvp = item.getAvp(SIP_AUTHENTICATION_SCHEME, VENDOR_ID_3GPP);
        Avp authorizationAvp = item.getAvp(SIP_AUTHORIZATION, VENDOR_ID_3GPP);

        // Lock first, so that SQN and state are read under the lock
        Subscriber subscriber = subscriberService.getSubscriberByImpiForUpdate(impi);
        Long identityError = checkIdentities(subscriber, List.of(impu));
        if (identityError != null) {
            Log.infof("MAR for IMPI %s and IMPU %s refused with %d", impi, impu, identityError);
            return experimentalAnswer(request, identityError);
        }
        ImsSubscription ims = subscriber.ims;

        if (schemeAvp == null || !DIGEST_AKAV1_MD5.equals(schemeAvp.getUTF8String())) {
            return experimentalAnswer(request, DIAMETER_ERROR_AUTH_SCHEME_NOT_SUPPORTED);
        }

        if (authorizationAvp != null) {
            byte[] randAuts = authorizationAvp.getOctetString();
            if (randAuts.length != RESYNCHRONIZATION_LENGTH) {
                Log.errorf("Resync SIP-Authorization of IMPI %s is %d octets, expected %d", impi, randAuts.length, RESYNCHRONIZATION_LENGTH);
                Answer answer = resultAnswer(request, ResultCode.INVALID_AVP_LENGTH);
                // Failed-AVP with the offending AVP in its group, RFC 6733 §7.1.5, §7.5
                answer.getAvps()
                        .addGroupedAvp(FAILED_AVP, true, false)
                        .addGroupedAvp(SIP_AUTH_DATA_ITEM, VENDOR_ID_3GPP, true, false)
                        .addAvp(SIP_AUTHORIZATION, randAuts, VENDOR_ID_3GPP, true, false);
                return answer;
            }
            // AUTS is processed only for the S-CSCF that holds the registration, TS 29.228 §6.3.1
            if (!sameServer(ims.scscfName, serverName)) {
                Log.warnf("Resync MAR for IMPI %s from %s, but %s is stored", impi, serverName, ims.scscfName);
                return resultAnswer(request, ResultCode.UNABLE_TO_COMPLY);
            }
            byte[] rand = Arrays.copyOfRange(randAuts, 0, RAND_LENGTH);
            byte[] auts = Arrays.copyOfRange(randAuts, RAND_LENGTH, RESYNCHRONIZATION_LENGTH);
            if (!authenticationVectorService.resynchronise(subscriber, rand, auts)) {
                Log.errorf("Re-synchronisation failed for IMPI %s, possible attack. Answering DIAMETER_UNABLE_TO_COMPLY", impi);
                return resultAnswer(request, ResultCode.UNABLE_TO_COMPLY);
            }
        } else {
            ims.scscfName = serverName;
            ims.authenticationPending = true;
        }

        AuthenticationVector vector = authenticationVectorService.nextVector(subscriber, Domain.IMS);
        Answer answer = resultAnswer(request, ResultCode.SUCCESS);
        AvpSet answerAvps = answer.getAvps();
        addUserName(answerAvps, impi);
        addPublicIdentity(answerAvps, impu);
        addAuthenticationVector(answerAvps, DIGEST_AKAV1_MD5, vector);
        return answer;
    }

    // TS 29.228 §6.1.2.1
    private Answer serverAssignment(Request request) throws AvpDataException, MissingAvpException {
        AvpSet avps = request.getAvps();
        Avp userNameAvp = avps.getAvp(USER_NAME);
        List<String> impus = new ArrayList<>();
        for (Avp avp : avps.getAvps(PUBLIC_IDENTITY, VENDOR_ID_3GPP)) {
            impus.add(avp.getUTF8String());
        }
        String serverName = requiredString(avps, SERVER_NAME, VENDOR_ID_3GPP);
        Avp typeAvp = required(avps, SERVER_ASSIGNMENT_TYPE, VENDOR_ID_3GPP);
        int type = typeAvp.getInteger32();
        int userDataAlreadyAvailable = 0;
        Avp userDataAlreadyAvailableAvp = avps.getAvp(USER_DATA_ALREADY_AVAILABLE, VENDOR_ID_3GPP);
        if (userDataAlreadyAvailableAvp != null) {
            userDataAlreadyAvailable = userDataAlreadyAvailableAvp.getInteger32();
        }

        // Lock first, by IMPI, or by IMPU when the request has no User-Name
        Subscriber subscriber;
        String impi;
        if (userNameAvp != null) {
            impi = userNameAvp.getUTF8String();
            subscriber = subscriberService.getSubscriberByImpiForUpdate(impi);
        } else if (!impus.isEmpty()) {
            impi = null;
            subscriber = subscriberService.getSubscriberByImpuForUpdate(impus.getFirst());
        } else {
            throw new MissingAvpException(USER_NAME, 0);
        }
        Long identityError = checkIdentities(subscriber, impus);
        if (identityError != null) {
            Log.infof("SAR for IMPI %s and IMPUs %s refused with %d", impi, impus, identityError);
            return experimentalAnswer(request, identityError);
        }
        ImsSubscription ims = subscriber.ims;
        if (impi == null) {
            impi = ims.impi;
        }

        if (impus.size() > 1 && SINGLE_IDENTITY_TYPES.contains(type)) {
            // Failed-AVP with the first occurrence over the limit, RFC 6733 §7.1.5
            Answer answer = resultAnswer(request, ResultCode.AVP_OCCURS_TOO_MANY_TIMES);
            addPublicIdentity(answer.getAvps().addGroupedAvp(FAILED_AVP, true, false), impus.get(1));
            return answer;
        }

        // Another S-CSCF holds the registration: change nothing, TS 29.228 §8.1.2
        if (ims.scscfName != null && !sameServer(ims.scscfName, serverName)) {
            Log.warnf("SAR type %d for IMPI %s from %s, but %s is stored", type, impi, serverName, ims.scscfName);
            if (type == NO_ASSIGNMENT) {
                return resultAnswer(request, ResultCode.UNABLE_TO_COMPLY);
            } else {
                Answer answer = experimentalAnswer(request, DIAMETER_ERROR_IDENTITY_ALREADY_REGISTERED);
                addUserName(answer.getAvps(), impi);
                addServerName(answer.getAvps(), ims.scscfName);
                return answer;
            }
        }

        boolean withUserData;
        if (type == NO_ASSIGNMENT) {
            if (ims.scscfName == null) {
                return resultAnswer(request, ResultCode.UNABLE_TO_COMPLY);
            }
            withUserData = true;
        } else if (type == SAR_REGISTRATION || type == RE_REGISTRATION) {
            ims.registrationState = RegistrationState.REGISTERED;
            ims.scscfName = serverName;
            ims.authenticationPending = false;
            withUserData = userDataAlreadyAvailable != USER_DATA_ALREADY_AVAILABLE_TRUE;
        } else if (type == TIMEOUT_DEREGISTRATION || type == USER_DEREGISTRATION
                || type == ADMINISTRATIVE_DEREGISTRATION || type == DEREGISTRATION_TOO_MUCH_DATA) {
            ims.registrationState = RegistrationState.NOT_REGISTERED;
            ims.scscfName = null;
            ims.authenticationPending = false;
            withUserData = false;
        } else if (type == TIMEOUT_DEREGISTRATION_STORE_SERVER_NAME || type == USER_DEREGISTRATION_STORE_SERVER_NAME) {
            // The HSS keeps the S-CSCF name, TS 29.228 §6.1.2.1
            ims.registrationState = RegistrationState.UNREGISTERED;
            withUserData = false;
        } else if (type == AUTHENTICATION_FAILURE || type == AUTHENTICATION_TIMEOUT) {
            ims.authenticationPending = false;
            if (ims.registrationState == RegistrationState.NOT_REGISTERED) {
                ims.scscfName = null;
            }
            withUserData = false;
        } else {
            // UNREGISTERED_USER (services for unregistered users are out of scope) and 12-14
            Log.warnf("SAR type %d for IMPI %s is not supported", type, impi);
            return resultAnswer(request, ResultCode.UNABLE_TO_COMPLY);
        }

        Answer answer = resultAnswer(request, ResultCode.SUCCESS);
        AvpSet answerAvps = answer.getAvps();
        addUserName(answerAvps, impi);
        if (withUserData) {
            addUserData(answerAvps, ImsUserProfileTranslator.toUserData(ims));
            addChargingInformation(answerAvps, primaryChargingCollectionFunction);
        }
        return answer;
    }

    // TS 29.228 §6.1.4.1
    private Answer locationInformation(Request request) throws AvpDataException, MissingAvpException {
        AvpSet avps = request.getAvps();
        String impu = requiredString(avps, PUBLIC_IDENTITY, VENDOR_ID_3GPP);
        boolean originating = avps.getAvp(ORIGINATING_REQUEST, VENDOR_ID_3GPP) != null;

        Subscriber subscriber = subscriberService.getSubscriberByImpu(impu);
        if (subscriber == null || subscriber.ims == null) {
            return experimentalAnswer(request, DIAMETER_ERROR_USER_UNKNOWN);
        }
        ImsSubscription ims = subscriber.ims;

        Answer answer;
        if (ims.scscfName != null && (isRegisteredOrUnregistered(ims) || originating)) {
            answer = resultAnswer(request, ResultCode.SUCCESS);
            addServerName(answer.getAvps(), ims.scscfName);
        } else if (originating) {
            answer = experimentalAnswer(request, DIAMETER_UNREGISTERED_SERVICE);
            addServerCapabilities(answer.getAvps(), ims);
        } else {
            answer = experimentalAnswer(request, DIAMETER_ERROR_IDENTITY_NOT_REGISTERED);
        }
        return answer;
    }

    /**
     * Adds Server-Capabilities with the S-CSCF names of the subscription's own set, otherwise of the
     * default set (TS 29.228 §6.7). Without a set or names the AVP is omitted, which lets the I-CSCF
     * pick any S-CSCF (TS 29.228 §6.1.1.1, §6.1.4.1). An invalid name throws {@link IllegalArgumentException}.
     */
    private void addServerCapabilities(AvpSet avps, ImsSubscription ims) {
        ServerCapabilitySet set = ims.serverCapabilities;
        if (set == null) {
            set = subscriberService.getDefaultServerCapabilitySet();
        }
        if (set == null || set.serverNames.isEmpty()) {
            Log.warnf("No S-CSCF names for IMPI %s, Server-Capabilities omitted", ims.impi);
        } else {
            ImsIdentities.validate(set);
            CxAvpTranslator.addServerCapabilities(avps, set.serverNames);
        }
    }

    /**
     * Checks that all IMPUs exist (else 5001) and belong to the subscription (else 5002),
     * TS 29.228 §6.1.1.1, §6.1.2.1, §6.3.1. Returns null when they do.
     */
    private Long checkIdentities(Subscriber subscriber, List<String> impus) {
        if (subscriber == null || subscriber.ims == null) {
            return DIAMETER_ERROR_USER_UNKNOWN;
        }
        boolean foreign = false;
        for (String impu : impus) {
            if (!belongsTo(subscriber.ims, impu)) {
                if (subscriberService.getSubscriberByImpu(impu) == null) {
                    return DIAMETER_ERROR_USER_UNKNOWN;
                } else {
                    foreign = true;
                }
            }
        }
        if (foreign) {
            return DIAMETER_ERROR_IDENTITIES_DONT_MATCH;
        } else {
            return null;
        }
    }

    private static boolean belongsTo(ImsSubscription ims, String impu) {
        String canonical = ImsIdentities.canonical(impu);
        for (ImsPublicIdentity identity : ims.publicIdentities) {
            if (ImsIdentities.canonical(identity.impu).equals(canonical)) {
                return true;
            }
        }
        return false;
    }

    private static boolean sameServer(String stored, String received) {
        if (stored == null) {
            return false;
        } else {
            return ImsIdentities.canonical(stored).equals(ImsIdentities.canonical(received));
        }
    }

    private static boolean isRegisteredOrUnregistered(ImsSubscription ims) {
        return ims.registrationState == RegistrationState.REGISTERED
                || ims.registrationState == RegistrationState.UNREGISTERED;
    }

    private static Answer invalidAvpValue(Request request, Avp avp) throws AvpDataException {
        Answer answer = resultAnswer(request, ResultCode.INVALID_AVP_VALUE);
        answer.getAvps().addGroupedAvp(FAILED_AVP, true, false)
                .addAvp(avp.getCode(), avp.getInteger32(), avp.getVendorId(), true, false);
        return answer;
    }

    private static Avp required(AvpSet avps, int code, long vendorId) throws MissingAvpException {
        Avp avp;
        if (vendorId == 0) {
            avp = avps.getAvp(code);
        } else {
            avp = avps.getAvp(code, vendorId);
        }
        if (avp == null) {
            throw new MissingAvpException(code, vendorId);
        }
        return avp;
    }

    private static String requiredString(AvpSet avps, int code, long vendorId) throws MissingAvpException, AvpDataException {
        return required(avps, code, vendorId).getUTF8String();
    }

    private static void logReceived(String command, AppRequestEvent request) {
        try {
            Log.info("Received " + command + " from " + request.getOriginHost());
        } catch (AvpDataException e) {
            Log.info("Received " + command + ". Couldn't decode Origin Host AVP");
        }
    }

    /**
     * A required AVP is missing: DIAMETER_MISSING_AVP with an example AVP in Failed-AVP, RFC 6733 §7.1.5.
     */
    static class MissingAvpException extends Exception {
        private final int code;
        private final long vendorId;

        MissingAvpException(int code, long vendorId) {
            super("Missing AVP " + code);
            this.code = code;
            this.vendorId = vendorId;
        }

        Answer answer(Request request) {
            Log.error("Cx request without AVP " + code);
            Answer answer = resultAnswer(request, ResultCode.MISSING_AVP);
            AvpSet failedAvp = answer.getAvps().addGroupedAvp(FAILED_AVP, true, false);
            // Example AVP with a minimal value: 4 zero octets for an Enumerated, else empty
            byte[] example;
            if (code == SERVER_ASSIGNMENT_TYPE) {
                example = new byte[4];
            } else {
                example = new byte[0];
            }
            if (vendorId == 0) {
                failedAvp.addAvp(code, example, true, false);
            } else {
                failedAvp.addAvp(code, example, vendorId, true, false);
            }
            return answer;
        }
    }
}
