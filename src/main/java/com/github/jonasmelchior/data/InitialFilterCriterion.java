package com.github.jonasmelchior.data;

import jakarta.persistence.Embeddable;

/**
 * Initial Filter Criteria of the service profile (TS 29.228 Annex B.2.2). The trigger point is a
 * Method SPT, AND-ed in Group 0 with a SessionCase SPT when {@code sessionCase} is set.
 */
@Embeddable
public class InitialFilterCriterion {

    public int priority;

    public String sipMethod;

    // DirectionOfRequest 0-4; null = no SessionCase SPT
    public Integer sessionCase;

    public String serverName;

    // 0 = SESSION_CONTINUED, 1 = SESSION_TERMINATED
    public int defaultHandling;

    // ApplicationServer/Extension/IncludeRegisterRequest (TS 29.228 Annex E)
    public boolean includeRegisterRequest;

    public InitialFilterCriterion() {
    }

    public InitialFilterCriterion(int priority, String sipMethod, Integer sessionCase, String serverName,
                                  int defaultHandling, boolean includeRegisterRequest) {
        this.priority = priority;
        this.sipMethod = sipMethod;
        this.sessionCase = sessionCase;
        this.serverName = serverName;
        this.defaultHandling = defaultHandling;
        this.includeRegisterRequest = includeRegisterRequest;
    }
}
