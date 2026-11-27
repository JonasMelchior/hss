package com.github.jonasmelchior.data;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.*;

import java.util.ArrayList;
import java.util.List;

/**
 * IMS subscription of a {@link Subscriber}: one IMPI, one implicit registration set and one
 * service profile. K, OPc and SQN are shared with S6a on the owning subscriber.
 * Registration state, S-CSCF name and the authentication pending flag apply to the whole
 * implicit registration set (TS 29.228 §6.5.1, §6.5.1.3; TS 23.228 §5.2.1a).
 */
@Entity
@Table(name = "ims_subscription")
public class ImsSubscription extends PanacheEntity {

    public enum RegistrationState {
        NOT_REGISTERED,
        REGISTERED,
        UNREGISTERED
    }

    @Column(unique = true, nullable = false)
    public String impi;

    @Enumerated(EnumType.STRING)
    public RegistrationState registrationState = RegistrationState.NOT_REGISTERED;

    public String scscfName;

    public boolean authenticationPending;

    // S-CSCF names for Server-Capabilities; null falls back to the default set. LAZY, so the
    // ForUpdate lookups get no outer join and lock only the subscriber row
    @ManyToOne(fetch = FetchType.LAZY)
    public ServerCapabilitySet serverCapabilities;

    // Provisioning order; the first non-barred IMPU is the default IMPU (TS 29.228 §6.5.1.1)
    @ElementCollection
    @CollectionTable(
            name = "ims_public_identity",
            joinColumns = @JoinColumn(name = "ims_subscription_id")
    )
    @OrderColumn(name = "position")
    public List<ImsPublicIdentity> publicIdentities = new ArrayList<>();

    @ElementCollection
    @CollectionTable(
            name = "ims_initial_filter_criterion",
            joinColumns = @JoinColumn(name = "ims_subscription_id")
    )
    public List<InitialFilterCriterion> initialFilterCriteria = new ArrayList<>();

    public ImsSubscription() {
    }
}
