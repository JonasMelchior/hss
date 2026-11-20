package com.github.jonasmelchior.service.subscriber.init;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.github.jonasmelchior.data.Subscriber;
import com.github.jonasmelchior.repository.APNProfileRepository;
import com.github.jonasmelchior.repository.SubscriberRepository;

import io.quarkus.arc.profile.UnlessBuildProfile;
import io.quarkus.logging.Log;
import io.quarkus.runtime.Startup;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

@ApplicationScoped
@Startup
@UnlessBuildProfile("test")
public class SubscriberInitializer {
    @Inject
    SubscriberRepository subscriberRepository;

    @Inject
    APNProfileRepository apnProfileRepository;

    @ConfigProperty(name = "subscriber.init.file")
    Optional<String> initFilePath;

    void onStart(@Observes StartupEvent ev) {
        if (initFilePath.isPresent()) {
            Log.infof("Initialization file found: %s. Starting import...", initFilePath.get());
            importSubscribers(initFilePath.get());
        } else {
            Log.info("No subscriber initialization file specified (subscriber.init.file). Skipping import.");
        }
    }

    @Transactional
    void importSubscribers(String pathStr) {
        try {
            Path path = Path.of(pathStr);
            if (!Files.exists(path)) {
                Log.errorf("Initialization file does not exist: %s", pathStr);
                return;
            }

            ObjectMapper mapper = new ObjectMapper();
            mapper.registerModule(new JavaTimeModule());
            mapper.configure(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
            
            // Try to read as a list or a single object
            String content = Files.readString(path);
            List<Subscriber> subscribers;
            
            if (content.trim().startsWith("[")) {
                subscribers = mapper.readValue(content, new TypeReference<List<Subscriber>>() {});
            } else {
                subscribers = List.of(mapper.readValue(content, Subscriber.class));
            }

            for (Subscriber s : subscribers) {
                if (subscriberRepository.findByImsi(s.imsi) == null) {
                    // Persist associated APN profiles first if they aren't already
                    if (s.apnProfiles != null) {
                        s.apnProfiles.forEach(apn -> {
                            if (apn.id == null) apnProfileRepository.persist(apn);
                        });
                    }
                    if (s.defaultApn != null && s.defaultApn.id == null) {
                        apnProfileRepository.persist(s.defaultApn);
                    }
                    
                    subscriberRepository.persist(s);
                    Log.infof("Imported subscriber: %s", s.imsi);
                } else {
                    Log.debugf("Subscriber %s already exists, skipping.", s.imsi);
                }
            }
            Log.info("Subscriber import completed successfully.");
        } catch (Exception e) {
            Log.error("Failed to import subscribers from JSON", e);
        }
    }
}
