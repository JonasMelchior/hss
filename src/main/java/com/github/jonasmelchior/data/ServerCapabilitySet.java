package com.github.jonasmelchior.data;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.*;

import java.util.ArrayList;
import java.util.List;

/**
 * Named set of S-CSCF names sent in Server-Capabilities, which the HSS keeps as part of the user
 * profile (TS 29.228 §6.7, TS 29.229 §6.3.4).
 */
@Entity
@Table(name = "server_capability_set")
public class ServerCapabilitySet extends PanacheEntity {

    @Column(unique = true, nullable = false)
    public String name;

    // Server-Name values (sip:/sips: URIs), in order of preference
    @ElementCollection
    @CollectionTable(
            name = "server_capability_set_server_name",
            joinColumns = @JoinColumn(name = "server_capability_set_id")
    )
    @OrderColumn(name = "position")
    @Column(name = "serverName")
    public List<String> serverNames = new ArrayList<>();

    public ServerCapabilitySet() {
    }
}
