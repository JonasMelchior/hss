package com.github.jonasmelchior.data;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;

/**
 * IMS Public User Identity of an implicit registration set. Barring comes only from the
 * provisioned flag (TS 29.228 BarringIndication).
 */
@Embeddable
public class ImsPublicIdentity {

    @Column(unique = true, nullable = false)
    public String impu;

    public boolean barred;

    public ImsPublicIdentity() {
    }

    public ImsPublicIdentity(String impu, boolean barred) {
        this.impu = impu;
        this.barred = barred;
    }
}
