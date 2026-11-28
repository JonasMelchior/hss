-- DEV ONLY: the test subscribers, reloaded at every %dev start (database.generation=drop-and-create). Never loaded in prod
-- (%prod sql-load-script=no-file); deployments seed from outside (oc-fed database/hss/seed.sql).
-- Same identities as oc-fed/kamailio/test/hss/provision.js and the oc-as seed (dev-test-subscribers.sql):
-- IMSI 00101000000000N is sip:mcdata00N@ims.mnc001.mcc001.3gppnetwork.org (alice, bob, router-abc, router-123).
-- IDs start at 9001 to stay clear of the sequences. One row per line: DevSeedTest parses the IMS rows.
-- Column names are the unquoted Java field names Hibernate generates (PostgreSQL folds them to lowercase).

-- One 'internet' APN per subscriber, used both as APN profile and as default APN
INSERT INTO apn_profile (id, apnName, pdnType, pdnGwAllocationType, qci, priorityLevel, preemptionCapability, preemptionVulnerability,
                         ambrUL, ambrDL) VALUES
    (9001, 'internet', 0, 1, 9, 8, true, false, 50000000, 100000000),
    (9002, 'internet', 0, 1, 9, 8, true, false, 50000000, 100000000),
    (9003, 'internet', 0, 1, 9, 8, true, false, 50000000, 100000000),
    (9004, 'internet', 0, 1, 9, 8, true, false, 50000000, 100000000);

-- Default S-CSCF names for Server-Capabilities (hss.cx.default-server-capability-set); the subscriptions
-- below have no own set, so they use this one
INSERT INTO server_capability_set (id, name) VALUES
    (9001, 'default');

INSERT INTO server_capability_set_server_name (server_capability_set_id, position, serverName) VALUES
    (9001, 0, 'sip:scscf.ims.mnc001.mcc001.3gppnetwork.org');

-- Canonical IMPI (ImsIdentities.canonical), not registered
INSERT INTO ims_subscription (id, impi, registrationState, scscfName, authenticationPending) VALUES
    (9001, '001010000000001@ims.mnc001.mcc001.3gppnetwork.org', 'NOT_REGISTERED', NULL, false),
    (9002, '001010000000002@ims.mnc001.mcc001.3gppnetwork.org', 'NOT_REGISTERED', NULL, false),
    (9003, '001010000000003@ims.mnc001.mcc001.3gppnetwork.org', 'NOT_REGISTERED', NULL, false),
    (9004, '001010000000004@ims.mnc001.mcc001.3gppnetwork.org', 'NOT_REGISTERED', NULL, false);

INSERT INTO ims_public_identity (ims_subscription_id, position, impu, barred) VALUES
    (9001, 0, 'sip:mcdata001@ims.mnc001.mcc001.3gppnetwork.org', false),
    (9002, 0, 'sip:mcdata002@ims.mnc001.mcc001.3gppnetwork.org', false),
    (9003, 0, 'sip:mcdata003@ims.mnc001.mcc001.3gppnetwork.org', false),
    (9004, 0, 'sip:mcdata004@ims.mnc001.mcc001.3gppnetwork.org', false);

-- REGISTER, originating session case, third-party registration at the MCX AS
INSERT INTO ims_initial_filter_criterion (ims_subscription_id, priority, sipMethod, sessionCase, serverName, defaultHandling,
                                          includeRegisterRequest) VALUES
    (9001, 0, 'REGISTER', 0, 'sip:mcx-as.ims.mnc001.mcc001.3gppnetwork.org', 0, true),
    (9002, 0, 'REGISTER', 0, 'sip:mcx-as.ims.mnc001.mcc001.3gppnetwork.org', 0, true),
    (9003, 0, 'REGISTER', 0, 'sip:mcx-as.ims.mnc001.mcc001.3gppnetwork.org', 0, true),
    (9004, 0, 'REGISTER', 0, 'sip:mcx-as.ims.mnc001.mcc001.3gppnetwork.org', 0, true);

-- Subscriber status 0 = SERVICE_GRANTED, network access mode 2 = ONLY_PACKET
INSERT INTO subscriber (id, imsi, msisdn, imei, kKey, opc, amf, sqn, subscriberStatus, accessRestrictionData, networkAccessMode,
                        ambrUplink, ambrDownlink, lastUpdated, purged, defaultApn_id, ims_id) VALUES
    (9001, '001010000000001', '001010000000001', '353490069873319', '465B5CE8B199B49FAA5F0A2EE238A6BC', 'E8ED289DEBA952E4283B54E88E6183CA', '8000', 0, 0, 0, 2, 50000000, 100000000, now(), false, 9001, 9001),
    (9002, '001010000000002', '001010000000002', NULL, '0396EB317B6D1C36F19C1C84CD6FFD16', 'C5D2E1C1A54A1A3EC8C9D79E1B3A0B51', '8000', 0, 0, 0, 2, 50000000, 100000000, now(), false, 9002, 9002),
    (9003, '001010000000003', '001010000000003', NULL, 'BBE411F3D4F34F310069113BE81B824B', '6365CBDCB3801A4DC5A7E64B090E8AE2', '8000', 0, 0, 0, 2, 50000000, 100000000, now(), false, 9003, 9003),
    (9004, '001010000000004', '001010000000004', NULL, 'B3CDB1E4391B50F94432772F59D8C9D8', 'EF72DA47B877A648F6282503B4E72596', '8000', 0, 0, 0, 2, 50000000, 100000000, now(), false, 9004, 9004);

INSERT INTO subscriber_apn_profiles (subscriber_id, apn_profile_id) VALUES
    (9001, 9001),
    (9002, 9002),
    (9003, 9003),
    (9004, 9004);

INSERT INTO subscriber_static_ip_apn_map (subscriber_id, apn, ip_address) VALUES
    (9001, 'internet', '10.1.2.3'),
    (9002, 'internet', '10.1.2.4'),
    (9003, 'internet', '10.1.2.5'),
    (9004, 'internet', '10.1.2.6');

INSERT INTO subscriber_apn_context_map (subscriber_id, context_id, apn_name) VALUES
    (9001, 1, 'internet'),
    (9002, 1, 'internet'),
    (9003, 1, 'internet'),
    (9004, 1, 'internet');
