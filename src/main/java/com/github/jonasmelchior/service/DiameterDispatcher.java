package com.github.jonasmelchior.service;

import com.github.jonasmelchior.service.cx.CxService;
import com.github.jonasmelchior.service.s6a.S6aService;
import io.quarkiverse.diameter.DiameterConfig;
import io.quarkiverse.diameter.DiameterService;
import io.quarkus.logging.Log;
import jakarta.inject.Inject;
import org.jdiameter.api.*;
import org.jdiameter.api.acc.ServerAccSession;
import org.jdiameter.api.acc.ServerAccSessionListener;
import org.jdiameter.api.acc.events.AccountRequest;
import org.jdiameter.api.app.AppAnswerEvent;
import org.jdiameter.api.app.AppRequestEvent;
import org.jdiameter.api.app.AppSession;
import org.jdiameter.client.api.ISessionFactory;

/**
 * The only {@link DiameterService}: receives every request of the configured applications and
 * hands it to the service of its application. quarkus-jdiameter registers each
 * {@code @DiameterService} bean's listener for every configured application, so one bean per
 * interface would leave only the last one reachable.
 * <p>
 * {@link ServerAccSessionListener} is only a marker: the interceptor sets up a listener only for
 * beans that implement a session listener interface, and registers a bean that is also a
 * {@link NetworkReqListener} directly. It also registers an accounting session factory, which is
 * unused, as no accounting application is configured. The S6a and CxDx listeners must not be the
 * marker, since the interceptor would replace their factories after this constructor has run.
 */
@DiameterService
public class DiameterDispatcher implements NetworkReqListener, ServerAccSessionListener {
    static final long S6A_APPLICATION_ID = 16777251;
    static final long CX_APPLICATION_ID = 16777216;

    private final S6aService s6aService;
    private final CxService cxService;

    @Inject
    public DiameterDispatcher(S6aService s6aService, CxService cxService, @DiameterConfig Stack stack) throws IllegalDiameterStateException {
        this.s6aService = s6aService;
        this.cxService = cxService;
        ISessionFactory sessionFactory = (ISessionFactory) stack.getSessionFactory();
        s6aService.registerSessionFactory(sessionFactory);
        cxService.registerSessionFactory(sessionFactory);
    }

    @Override
    public Answer processRequest(Request request) {
        long applicationId = request.getApplicationId();
        if (applicationId == S6A_APPLICATION_ID) {
            return s6aService.processRequest(request);
        } else if (applicationId == CX_APPLICATION_ID) {
            return cxService.processRequest(request);
        } else {
            Log.warn("Request for unsupported application " + applicationId);
            // RFC 6733 §7.1.3
            Answer answer = request.createAnswer(ResultCode.APPLICATION_UNSUPPORTED);
            answer.setError(true);
            return answer;
        }
    }

    @Override
    public void doAccRequestEvent(ServerAccSession session, AccountRequest request) throws InternalException, IllegalDiameterStateException, RouteException, OverloadException {

    }

    @Override
    public void doOtherEvent(AppSession session, AppRequestEvent request, AppAnswerEvent answer) throws InternalException, IllegalDiameterStateException, RouteException, OverloadException {

    }
}
