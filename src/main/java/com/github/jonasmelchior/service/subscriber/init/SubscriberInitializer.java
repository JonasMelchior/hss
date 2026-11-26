package com.github.jonasmelchior.service.subscriber.init;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.github.jonasmelchior.data.ImsPublicIdentity;
import com.github.jonasmelchior.data.ImsSubscription;
import com.github.jonasmelchior.data.Subscriber;
import com.github.jonasmelchior.repository.APNProfileRepository;
import com.github.jonasmelchior.repository.SubscriberRepository;
import com.github.jonasmelchior.service.subscriber.ImsIdentities;

import io.quarkus.arc.profile.UnlessBuildProfile;
import io.quarkus.logging.Log;
import io.quarkus.runtime.Startup;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.io.IOException;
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

            List<Subscriber> subscribers = readSubscribers(Files.readString(path));

            for (Subscriber s : subscribers) {
                if (s.ims != null) {
                    try {
                        prepareIms(s.ims);
                    } catch (IllegalArgumentException e) {
                        Log.errorf("Subscriber %s rejected: %s", s.imsi, e.getMessage());
                        continue;
                    }
                }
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

    // A single subscriber object or a list of them
    static List<Subscriber> readSubscribers(String content) throws IOException {
        ObjectMapper mapper = new ObjectMapper();
        mapper.registerModule(new JavaTimeModule());
        mapper.configure(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

        if (content.trim().startsWith("[")) {
            return mapper.readValue(content, new TypeReference<List<Subscriber>>() {});
        } else {
            return List.of(mapper.readValue(content, Subscriber.class));
        }
    }

    // Canonicalises the IMPI and IMPUs, then applies the provisioning rules
    static void prepareIms(ImsSubscription ims) {
        ims.impi = ImsIdentities.canonical(ims.impi);
        if (ims.publicIdentities != null) {
            for (ImsPublicIdentity identity : ims.publicIdentities) {
                identity.impu = ImsIdentities.canonical(identity.impu);
            }
        }
        ImsIdentities.validate(ims);
    }
}
