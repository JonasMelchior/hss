package com.github.jonasmelchior.service;

import com.github.jonasmelchior.service.cx.CxService;
import com.github.jonasmelchior.service.s6a.S6aService;
import org.jdiameter.api.Answer;
import org.jdiameter.api.NetworkReqListener;
import org.jdiameter.api.Request;
import org.jdiameter.api.Stack;
import org.jdiameter.api.acc.ServerAccSessionListener;
import org.jdiameter.api.cxdx.ServerCxDxSessionListener;
import org.jdiameter.api.s6a.ServerS6aSessionListener;
import org.jdiameter.client.api.IMessage;
import org.jdiameter.client.api.ISessionFactory;
import org.jdiameter.client.impl.parser.MessageParser;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class DiameterDispatcherTest {
    RecordingS6aService s6aService;
    RecordingCxService cxService;
    ISessionFactory sessionFactory;
    DiameterDispatcher dispatcher;

    @BeforeEach
    void setUp() throws Exception {
        s6aService = new RecordingS6aService();
        cxService = new RecordingCxService();
        sessionFactory = (ISessionFactory) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[]{ISessionFactory.class},
                (proxy, method, args) -> {
                    throw new UnsupportedOperationException(method.getName());
                });
        Stack stack = (Stack) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[]{Stack.class},
                (proxy, method, args) -> {
                    if (method.getName().equals("getSessionFactory")) {
                        return sessionFactory;
                    } else {
                        throw new UnsupportedOperationException(method.getName());
                    }
                });
        dispatcher = new DiameterDispatcher(s6aService, cxService, stack);
    }

    @Test
    void constructorRegistersBothSessionFactories() {
        assertSame(sessionFactory, s6aService.registeredFactory);
        assertSame(sessionFactory, cxService.registeredFactory);
    }

    @Test
    void dispatcherIsMarkedOnlyAsAccountingListener() {
        assertInstanceOf(NetworkReqListener.class, dispatcher);
        assertInstanceOf(ServerAccSessionListener.class, dispatcher);
        assertFalse(dispatcher instanceof ServerS6aSessionListener);
        assertFalse(dispatcher instanceof ServerCxDxSessionListener);
    }

    @Test
    void s6aRequestReachesOnlyS6aService() {
        Request request = request(318, 16777251);

        dispatcher.processRequest(request);

        assertEquals(List.of(request), s6aService.requests);
        assertTrue(cxService.requests.isEmpty());
    }

    @Test
    void cxRequestReachesOnlyCxService() {
        Request request = request(300, 16777216);

        dispatcher.processRequest(request);

        assertEquals(List.of(request), cxService.requests);
        assertTrue(s6aService.requests.isEmpty());
    }

    @Test
    void otherApplicationGivesApplicationUnsupportedWithErrorBit() throws Exception {
        Answer answer = dispatcher.processRequest(request(272, 4));

        assertEquals(3007, answer.getAvps().getAvp(268).getUnsigned32());
        assertTrue(answer.isError());
        assertTrue(s6aService.requests.isEmpty());
        assertTrue(cxService.requests.isEmpty());
    }

    private static Request request(int command, long applicationId) {
        IMessage request = new MessageParser().createEmptyMessage(command, applicationId);
        request.setRequest(true);
        request.getAvps().addAvp(263, "mme;1;1", true, false, false); // Session-Id
        return request;
    }

    private static class RecordingS6aService extends S6aService {
        ISessionFactory registeredFactory;
        final List<Request> requests = new ArrayList<>();

        @Override
        public void registerSessionFactory(ISessionFactory sessionFactory) {
            registeredFactory = sessionFactory;
        }

        @Override
        public Answer processRequest(Request request) {
            requests.add(request);
            return null;
        }
    }

    private static class RecordingCxService extends CxService {
        ISessionFactory registeredFactory;
        final List<Request> requests = new ArrayList<>();

        @Override
        public void registerSessionFactory(ISessionFactory sessionFactory) {
            registeredFactory = sessionFactory;
        }

        @Override
        public Answer processRequest(Request request) {
            requests.add(request);
            return null;
        }
    }
}
