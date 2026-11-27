package com.github.jonasmelchior.repository;

import com.github.jonasmelchior.data.ServerCapabilitySet;
import io.quarkus.hibernate.orm.panache.PanacheRepository;
import jakarta.enterprise.context.ApplicationScoped;

@ApplicationScoped
public class ServerCapabilitySetRepository implements PanacheRepository<ServerCapabilitySet> {
    public ServerCapabilitySet findByName(String name) {
        return find("name", name).firstResult();
    }
}
