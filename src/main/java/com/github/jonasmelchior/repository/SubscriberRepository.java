package com.github.jonasmelchior.repository;

import com.github.jonasmelchior.data.Subscriber;
import io.quarkus.hibernate.orm.panache.PanacheRepository;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.LockModeType;

@ApplicationScoped
public class SubscriberRepository implements PanacheRepository<Subscriber> {
    // The lock covers the subscriber row only, which also guards the SQN shared by S6a and Cx
    private static final String IMPI_QUERY = "select s from Subscriber s join s.ims i where i.impi = ?1";
    private static final String IMPU_QUERY = "select s from Subscriber s join s.ims i join i.publicIdentities p where p.impu = ?1";

    public Subscriber findByImsi(String imsi) {
        return find("imsi", imsi).firstResult();
    }

    public Subscriber findByImsiForUpdate(String imsi) {
        return find("imsi", imsi).withLock(LockModeType.PESSIMISTIC_WRITE).firstResult();
    }

    public Subscriber findByImpi(String impi) {
        return find(IMPI_QUERY, impi).firstResult();
    }

    public Subscriber findByImpiForUpdate(String impi) {
        return find(IMPI_QUERY, impi).withLock(LockModeType.PESSIMISTIC_WRITE).firstResult();
    }

    public Subscriber findByImpu(String impu) {
        return find(IMPU_QUERY, impu).firstResult();
    }

    public Subscriber findByImpuForUpdate(String impu) {
        return find(IMPU_QUERY, impu).withLock(LockModeType.PESSIMISTIC_WRITE).firstResult();
    }
}
